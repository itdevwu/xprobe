/* Online NVTX attach to the NVTX libraries a running target maps.
 * Included by cupti_agent.c; not a separate translation unit. */

/*
 * Online NVTX attach. Each library that embeds the NVTX v3 headers keeps a
 * local nvtxGetExportTable_v3 in its .symtab; the NVTX v2 libnvToolsExt.so.1
 * (linked by PyTorch 2.3, for example) exports nvtxGetExportTable. Handing
 * the table to cuptiNvtxInitialize2 or cuptiNvtxInitialize routes that copy's
 * NVTX calls to CUPTI even after the copy initialized with no tool.
 *
 * ARM does this in two steps on the control thread:
 * - prepare_nvtx_libraries(), before ARM takes flush_mutex, goes through the
 *   objects the loader lists. It pins each with dlopen(RTLD_NOLOAD) and keeps
 *   its program headers, finds its file through /proc/self/maps (the loader's
 *   name may be relative), and uses the file only when it is the mapped file
 *   (same inode) or carries the same build ID, and its code at each symbol
 *   matches memory. It then runs each v3 copy's own initializer: initializing
 *   after the attach, with no injection library, would clear every dispatch
 *   slot, and with NVTX_INJECTION64_PATH the initializer loads that library,
 *   which may be this Agent calling back into it.
 * - attach_nvtx_libraries(), under flush_mutex, routes the prepared tables,
 *   skipping those NVTX_INJECTION64_PATH already routed.
 *
 * CUPTI rejects a second attach of a v2 table, so each object is attached
 * once and keeps its pin; one whose attach failed after CUPTI was called is
 * retried with the pin it holds. Strings and domains registered before the
 * attach got NULL handles from the no-op dispatch and stay unnamed.
 */
#define XPROBE_NVTX_OBJECT_CAPACITY 4096U
#define XPROBE_NVTX_SEGMENT_CAPACITY 64U
#define XPROBE_NVTX_CODE_CHECK_BYTES 16U

enum xprobe_nvtx_object_state {
    XPROBE_NVTX_OBJECT_ATTACHED = 1,
    XPROBE_NVTX_OBJECT_WITHOUT_NVTX = 2,
    /* CUPTI was called and failed: the object keeps one pin for a retry. */
    XPROBE_NVTX_OBJECT_FAILED = 3
};

struct xprobe_nvtx_object {
    uintptr_t base;
    dev_t device;
    ino_t inode;
    int state;
};

/* Objects ARM is done with; only the control thread touches these. */
static struct xprobe_nvtx_object nvtx_objects[XPROBE_NVTX_OBJECT_CAPACITY];
static uint32_t nvtx_object_count;

struct xprobe_nvtx_candidate {
    uintptr_t base;
    int is_main;
    char *name;
};

struct xprobe_nvtx_scan {
    struct xprobe_nvtx_candidate *candidates;
    uint32_t count;
    uint32_t seen;
    uintptr_t agent_base;
};

/* An object's own copy of its program headers, taken after it is pinned. */
struct xprobe_nvtx_loaded {
    uintptr_t base;
    int is_main;
    const char *name;
    Elf64_Phdr segments[XPROBE_NVTX_SEGMENT_CAPACITY];
    Elf64_Half segment_count;
    int found;
    uint32_t index;
};

/* A table prepare_nvtx_libraries() found for attach_nvtx_libraries(). */
struct xprobe_nvtx_prepared {
    uintptr_t table;
    int version;
    /* The pin to keep on success; NULL when an earlier ARM holds it. */
    void *handle;
    struct xprobe_nvtx_object identity;
    char *path;
};

enum {
    XPROBE_NVTX_PREPARE_NONE = 0,
    XPROBE_NVTX_PREPARE_READY = 1,
    XPROBE_NVTX_PREPARE_OTHER_TOOL = 2
};

static struct xprobe_nvtx_prepared *nvtx_prepared;
static uint32_t nvtx_prepared_count;
static int nvtx_prepare_state;

static struct xprobe_nvtx_object *find_nvtx_object(const struct xprobe_nvtx_object *identity)
{
    for (uint32_t index = 0U; index < nvtx_object_count; ++index) {
        if (nvtx_objects[index].base == identity->base &&
            nvtx_objects[index].device == identity->device &&
            nvtx_objects[index].inode == identity->inode) {
            return &nvtx_objects[index];
        }
    }
    return NULL;
}

/* Record an outcome; an object already listed takes the new state. */
static void remember_nvtx_object(const struct xprobe_nvtx_object *identity, int state)
{
    struct xprobe_nvtx_object *object = find_nvtx_object(identity);

    if (object == NULL) {
        if (nvtx_object_count == XPROBE_NVTX_OBJECT_CAPACITY) {
            return;
        }
        object = &nvtx_objects[nvtx_object_count++];
        *object = *identity;
    }
    object->state = state;
}

/* Runs under the loader's lock: copy what the scan needs, load nothing. */
static int collect_nvtx_candidate(struct dl_phdr_info *info, size_t size, void *data)
{
    struct xprobe_nvtx_scan *scan = data;
    struct xprobe_nvtx_candidate *candidate;
    int is_main = scan->seen == 0U;

    (void)size;
    ++scan->seen;
    /* The vDSO has a name without a file; the Agent has no NVTX copy. */
    if ((!is_main && (info->dlpi_name == NULL || info->dlpi_name[0] == '\0')) ||
        (uintptr_t)info->dlpi_addr == scan->agent_base ||
        scan->count == XPROBE_NVTX_OBJECT_CAPACITY) {
        return 0;
    }
    candidate = &scan->candidates[scan->count];
    candidate->name = strdup(is_main || info->dlpi_name == NULL ? "" : info->dlpi_name);
    if (candidate->name == NULL) {
        return 0;
    }
    candidate->base = (uintptr_t)info->dlpi_addr;
    candidate->is_main = is_main;
    ++scan->count;
    return 0;
}

/* Runs under the loader's lock: copy the pinned object's program headers. */
static int copy_loaded_segments(struct dl_phdr_info *info, size_t size, void *data)
{
    struct xprobe_nvtx_loaded *loaded = data;
    uint32_t index = loaded->index++;

    (void)size;
    if (loaded->found != 0 || (uintptr_t)info->dlpi_addr != loaded->base ||
        (loaded->is_main != 0 ? index != 0U
                              : info->dlpi_name == NULL ||
                                    strcmp(info->dlpi_name, loaded->name) != 0)) {
        return 0;
    }
    if (info->dlpi_phnum > XPROBE_NVTX_SEGMENT_CAPACITY) {
        return 1;
    }
    memcpy(loaded->segments, info->dlpi_phdr, info->dlpi_phnum * sizeof(Elf64_Phdr));
    loaded->segment_count = info->dlpi_phnum;
    loaded->found = 1;
    return 1;
}

/* The file the kernel mapped at an object's first segment, from
 * /proc/self/maps, with its device and inode. */
static int find_mapped_file(const struct xprobe_nvtx_loaded *loaded, char *path,
                            size_t path_size, dev_t *device, ino_t *inode)
{
    char line[PATH_MAX + 128];
    uintptr_t first = 0U;
    int found = 0;
    FILE *maps;

    for (Elf64_Half index = 0U; index < loaded->segment_count; ++index) {
        if (loaded->segments[index].p_type == PT_LOAD &&
            loaded->segments[index].p_offset == 0U) {
            first = loaded->base + (uintptr_t)(loaded->segments[index].p_vaddr &
                                               ~(uint64_t)0xfffU);
            found = 1;
            break;
        }
    }
    if (found == 0) {
        return 0;
    }
    maps = fopen("/proc/self/maps", "re");
    if (maps == NULL) {
        return 0;
    }
    found = 0;
    while (fgets(line, sizeof(line), maps) != NULL) {
        unsigned long start;
        unsigned long offset;
        unsigned int major_number;
        unsigned int minor_number;
        unsigned long inode_number;
        int consumed = 0;
        size_t length;
        char *name;

        if (sscanf(line, "%lx-%*x %*s %lx %x:%x %lu %n", &start, &offset, &major_number,
                   &minor_number, &inode_number, &consumed) < 5 ||
            consumed == 0 || start != first || offset != 0U) {
            continue;
        }
        name = line + consumed;
        length = strcspn(name, "\n");
        name[length] = '\0';
        if (name[0] != '/' || length >= path_size ||
            (length >= sizeof(" (deleted)") - 1U &&
             strcmp(name + length - (sizeof(" (deleted)") - 1U), " (deleted)") == 0)) {
            break;
        }
        memcpy(path, name, length + 1U);
        *device = makedev(major_number, minor_number);
        *inode = (ino_t)inode_number;
        found = 1;
        break;
    }
    fclose(maps);
    return found;
}

static size_t align_note(size_t value, size_t alignment)
{
    return (value + alignment - 1U) & ~(alignment - 1U);
}

/* The GNU build ID in a run of ELF notes. */
static int find_build_id(const unsigned char *notes, size_t size, size_t alignment,
                         const unsigned char **id, size_t *length)
{
    size_t offset = 0U;

    while (size - offset >= sizeof(Elf64_Nhdr)) {
        Elf64_Nhdr note;
        size_t name_size;
        size_t description_size;

        memcpy(&note, notes + offset, sizeof(note));
        offset += sizeof(note);
        name_size = align_note(note.n_namesz, alignment);
        description_size = align_note(note.n_descsz, alignment);
        if (name_size > size - offset) {
            return 0;
        }
        if (note.n_type == NT_GNU_BUILD_ID && note.n_namesz == 4U &&
            memcmp(notes + offset, "GNU", 4U) == 0) {
            if (note.n_descsz == 0U || note.n_descsz > size - offset - name_size) {
                return 0;
            }
            *id = notes + offset + name_size;
            *length = note.n_descsz;
            return 1;
        }
        offset += name_size;
        if (description_size > size - offset) {
            return 0;
        }
        offset += description_size;
    }
    return 0;
}

static size_t note_alignment(const Elf64_Phdr *segment)
{
    return segment->p_align == 8U ? 8U : 4U;
}

/* The loaded segment holding a virtual address range, if any. */
static const Elf64_Phdr *loaded_segment(const struct xprobe_nvtx_loaded *loaded,
                                        uint64_t address, uint64_t length, int executable)
{
    for (Elf64_Half index = 0U; index < loaded->segment_count; ++index) {
        const Elf64_Phdr *segment = &loaded->segments[index];

        if (segment->p_type == PT_LOAD &&
            (executable == 0 || (segment->p_flags & PF_X) != 0U) &&
            address >= segment->p_vaddr && length <= segment->p_filesz &&
            address - segment->p_vaddr <= segment->p_filesz - length) {
            return segment;
        }
    }
    return NULL;
}

/* The loaded object's build ID, read from its PT_NOTE segments in memory. */
static int loaded_build_id(const struct xprobe_nvtx_loaded *loaded,
                           const unsigned char **id, size_t *length)
{
    for (Elf64_Half index = 0U; index < loaded->segment_count; ++index) {
        const Elf64_Phdr *note = &loaded->segments[index];

        if (note->p_type == PT_NOTE &&
            loaded_segment(loaded, note->p_vaddr, note->p_filesz, 0) != NULL &&
            find_build_id((const unsigned char *)(loaded->base + (uintptr_t)note->p_vaddr),
                          note->p_filesz, note_alignment(note), id, length) != 0) {
            return 1;
        }
    }
    return 0;
}

struct xprobe_elf_image {
    const unsigned char *bytes;
    size_t size;
    Elf64_Ehdr header;
};

static int elf_range(const struct xprobe_elf_image *image, uint64_t offset, uint64_t length)
{
    return offset <= image->size && length <= image->size - offset;
}

/* Whether the file holds the loaded object: the same program headers, and
 * either the mapped inode or the same build ID. */
static int elf_matches_loaded(const struct xprobe_elf_image *image,
                              const struct xprobe_nvtx_loaded *loaded, int same_inode)
{
    const unsigned char *loaded_id = NULL;
    const unsigned char *file_id = NULL;
    size_t loaded_length = 0U;
    size_t file_length = 0U;
    int file_has_id = 0;

    if (image->header.e_phnum != loaded->segment_count ||
        image->header.e_phentsize != sizeof(Elf64_Phdr) ||
        !elf_range(image, image->header.e_phoff,
                   (uint64_t)image->header.e_phnum * sizeof(Elf64_Phdr))) {
        return 0;
    }
    for (Elf64_Half index = 0U; index < image->header.e_phnum; ++index) {
        Elf64_Phdr segment;
        const Elf64_Phdr *mapped = &loaded->segments[index];

        memcpy(&segment, image->bytes + image->header.e_phoff + index * sizeof(segment),
               sizeof(segment));
        if (segment.p_type != mapped->p_type || segment.p_flags != mapped->p_flags ||
            segment.p_offset != mapped->p_offset || segment.p_vaddr != mapped->p_vaddr ||
            segment.p_filesz != mapped->p_filesz || segment.p_memsz != mapped->p_memsz) {
            return 0;
        }
        if (segment.p_type == PT_NOTE && file_has_id == 0 &&
            elf_range(image, segment.p_offset, segment.p_filesz)) {
            file_has_id = find_build_id(image->bytes + segment.p_offset, segment.p_filesz,
                                        note_alignment(&segment), &file_id, &file_length);
        }
    }
    if (file_has_id != 0 && loaded_build_id(loaded, &loaded_id, &loaded_length) != 0) {
        return file_length == loaded_length &&
               memcmp(file_id, loaded_id, file_length) == 0;
    }
    return same_inode;
}

/* The values of defined function symbols, from .symtab and .dynsym. */
static void find_elf_functions(const struct xprobe_elf_image *image,
                               const char *const *names, uint64_t *values, size_t count)
{
    if (image->header.e_shentsize != sizeof(Elf64_Shdr) ||
        !elf_range(image, image->header.e_shoff,
                   (uint64_t)image->header.e_shnum * sizeof(Elf64_Shdr))) {
        return;
    }
    for (Elf64_Half index = 0U; index < image->header.e_shnum; ++index) {
        Elf64_Shdr symbols;
        Elf64_Shdr strings;

        memcpy(&symbols, image->bytes + image->header.e_shoff + index * sizeof(symbols),
               sizeof(symbols));
        if ((symbols.sh_type != SHT_SYMTAB && symbols.sh_type != SHT_DYNSYM) ||
            symbols.sh_link >= image->header.e_shnum ||
            !elf_range(image, symbols.sh_offset, symbols.sh_size)) {
            continue;
        }
        memcpy(&strings,
               image->bytes + image->header.e_shoff + symbols.sh_link * sizeof(strings),
               sizeof(strings));
        if (!elf_range(image, strings.sh_offset, strings.sh_size)) {
            continue;
        }
        for (uint64_t entry = 0U; entry < symbols.sh_size / sizeof(Elf64_Sym); ++entry) {
            Elf64_Sym symbol;
            const char *name;
            uint64_t room;

            memcpy(&symbol, image->bytes + symbols.sh_offset + entry * sizeof(symbol),
                   sizeof(symbol));
            if (ELF64_ST_TYPE(symbol.st_info) != STT_FUNC || symbol.st_value == 0U ||
                symbol.st_shndx == SHN_UNDEF || symbol.st_name >= strings.sh_size) {
                continue;
            }
            name = (const char *)image->bytes + strings.sh_offset + symbol.st_name;
            room = strings.sh_size - symbol.st_name;
            for (size_t wanted = 0U; wanted < count; ++wanted) {
                size_t length = strlen(names[wanted]);

                if (values[wanted] == 0U && room > length &&
                    memcmp(name, names[wanted], length + 1U) == 0) {
                    values[wanted] = symbol.st_value;
                }
            }
        }
    }
}

/* A symbol is used only inside an executable segment of the loaded object,
 * and only when the file's code there matches memory. */
static int loaded_function_matches(const struct xprobe_elf_image *image,
                                   const struct xprobe_nvtx_loaded *loaded, uint64_t value)
{
    const Elf64_Phdr *segment;
    uint64_t file_offset;

    if (value > UINTPTR_MAX - loaded->base) {
        return 0;
    }
    segment = loaded_segment(loaded, value, XPROBE_NVTX_CODE_CHECK_BYTES, 1);
    if (segment == NULL) {
        return 0;
    }
    file_offset = segment->p_offset + (value - segment->p_vaddr);
    return elf_range(image, file_offset, XPROBE_NVTX_CODE_CHECK_BYTES) &&
           memcmp(image->bytes + file_offset,
                  (const void *)(loaded->base + (uintptr_t)value),
                  XPROBE_NVTX_CODE_CHECK_BYTES) == 0;
}

static void release_nvtx_pin(void *handle)
{
    if (handle != NULL) {
        (void)dlclose(handle);
    }
}

/* Pin one loaded object, check it against its file, and queue its NVTX
 * table; a v3 copy runs its own initializer first. */
static void prepare_nvtx_object(const struct xprobe_nvtx_candidate *candidate)
{
    static const char *const names[] = {
        "nvtxGetExportTable_v3",
        "nvtxInitialize_impl_init_v3",
        "nvtxGetExportTable",
    };
    uint64_t values[3] = {0U, 0U, 0U};
    struct xprobe_nvtx_loaded loaded;
    struct xprobe_nvtx_object identity;
    struct xprobe_nvtx_object *known;
    struct xprobe_nvtx_prepared *entry;
    struct xprobe_elf_image image;
    struct link_map *map = NULL;
    struct stat file_status;
    char path[PATH_MAX];
    int same_inode;
    int matches;
    void *handle;
    void *mapped;
    int descriptor;

    handle = candidate->is_main ? dlopen(NULL, RTLD_LAZY | RTLD_NOLOAD)
                                : dlopen(candidate->name, RTLD_LAZY | RTLD_NOLOAD);
    if (handle == NULL) {
        return;
    }
    memset(&loaded, 0, sizeof(loaded));
    loaded.base = candidate->base;
    loaded.is_main = candidate->is_main;
    loaded.name = candidate->name;
    if (dlinfo(handle, RTLD_DI_LINKMAP, &map) != 0 || map == NULL ||
        (uintptr_t)map->l_addr != candidate->base ||
        (dl_iterate_phdr(copy_loaded_segments, &loaded), loaded.found == 0)) {
        release_nvtx_pin(handle);
        return;
    }
    memset(&identity, 0, sizeof(identity));
    identity.base = candidate->base;
    if (find_mapped_file(&loaded, path, sizeof(path), &identity.device, &identity.inode) == 0) {
        release_nvtx_pin(handle);
        return;
    }
    known = find_nvtx_object(&identity);
    if (known != NULL && known->state != XPROBE_NVTX_OBJECT_FAILED) {
        release_nvtx_pin(handle);
        return;
    }
    if (known != NULL) {
        /* The failed attach kept its pin. */
        release_nvtx_pin(handle);
        handle = NULL;
    }
    descriptor = open(path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        release_nvtx_pin(handle);
        return;
    }
    if (fstat(descriptor, &file_status) != 0 || !S_ISREG(file_status.st_mode) ||
        file_status.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(descriptor);
        release_nvtx_pin(handle);
        return;
    }
    same_inode = file_status.st_dev == identity.device && file_status.st_ino == identity.inode;
    /* With the inode verified, truncating this file would also break the
     * target's own mapping of it. */
    mapped = mmap(NULL, (size_t)file_status.st_size, PROT_READ, MAP_PRIVATE, descriptor, 0);
    close(descriptor);
    if (mapped == MAP_FAILED) {
        release_nvtx_pin(handle);
        return;
    }
    image.bytes = mapped;
    image.size = (size_t)file_status.st_size;
    memcpy(&image.header, image.bytes, sizeof(image.header));
    matches = memcmp(image.header.e_ident, ELFMAG, SELFMAG) == 0 &&
              image.header.e_ident[EI_CLASS] == ELFCLASS64 &&
              elf_matches_loaded(&image, &loaded, same_inode) != 0;
    if (matches != 0) {
        find_elf_functions(&image, names, values, sizeof(values) / sizeof(values[0]));
        for (size_t index = 0U; index < sizeof(values) / sizeof(values[0]); ++index) {
            if (values[index] != 0U &&
                loaded_function_matches(&image, &loaded, values[index]) == 0) {
                matches = 0;
            }
        }
    }
    munmap(mapped, image.size);
    if (matches == 0) {
        fprintf(stderr,
                "xprobe CUPTI: %s does not match the object the target loaded; "
                "not attaching its NVTX\n",
                path);
        remember_nvtx_object(&identity, XPROBE_NVTX_OBJECT_WITHOUT_NVTX);
        release_nvtx_pin(handle);
        return;
    }
    if (values[0] != 0U && values[1] == 0U) {
        fprintf(stderr,
                "xprobe CUPTI: %s has an NVTX v3 copy without its initializer "
                "symbol; not attaching it\n",
                path);
        values[0] = 0U;
    }
    if (values[0] == 0U && values[2] == 0U) {
        remember_nvtx_object(&identity, XPROBE_NVTX_OBJECT_WITHOUT_NVTX);
        release_nvtx_pin(handle);
        return;
    }
    if (values[0] != 0U) {
        void (*initialize)(const void *) =
            (void (*)(const void *))(candidate->base + (uintptr_t)values[1]);

        initialize(NULL);
    }
    entry = &nvtx_prepared[nvtx_prepared_count];
    entry->table = candidate->base + (uintptr_t)(values[0] != 0U ? values[0] : values[2]);
    entry->version = values[0] != 0U ? 2 : 1;
    entry->handle = handle;
    entry->identity = identity;
    entry->path = strdup(path);
    ++nvtx_prepared_count;
}

static void release_prepared_nvtx(void)
{
    for (uint32_t index = 0U; index < nvtx_prepared_count; ++index) {
        release_nvtx_pin(nvtx_prepared[index].handle);
        free(nvtx_prepared[index].path);
    }
    free(nvtx_prepared);
    nvtx_prepared = NULL;
    nvtx_prepared_count = 0U;
    nvtx_prepare_state = XPROBE_NVTX_PREPARE_NONE;
}

/* NVTX_INJECTION64_PATH naming a library other than this Agent: another
 * tool owns the target's NVTX. A path names a library only when it is a
 * regular file; a bare name is what the loader resolves it to, which counts
 * as another tool unless it is this Agent already loaded. */
static int nvtx_injection_names_other_tool(void)
{
    const char *configured = getenv("NVTX_INJECTION64_PATH");
    struct stat configured_status;
    struct stat agent_file;
    Dl_info agent;
    void *configured_handle;
    void *agent_handle;
    int other;

    if (configured == NULL || configured[0] == '\0' ||
        dladdr(&nvtx_object_count, &agent) == 0 || agent.dli_fname == NULL) {
        return 0;
    }
    if (strchr(configured, '/') != NULL) {
        if (stat(configured, &configured_status) != 0 || !S_ISREG(configured_status.st_mode)) {
            return 0;
        }
        return stat(agent.dli_fname, &agent_file) != 0 ||
               agent_file.st_dev != configured_status.st_dev ||
               agent_file.st_ino != configured_status.st_ino;
    }
    configured_handle = dlopen(configured, RTLD_LAZY | RTLD_NOLOAD);
    if (configured_handle == NULL) {
        return 1;
    }
    agent_handle = dlopen(agent.dli_fname, RTLD_LAZY | RTLD_NOLOAD);
    other = agent_handle != configured_handle;
    release_nvtx_pin(agent_handle);
    release_nvtx_pin(configured_handle);
    return other;
}

/* Control thread, before ARM takes flush_mutex: see the block comment. */
static void prepare_nvtx_libraries(void)
{
    struct xprobe_nvtx_scan scan;
    Dl_info agent;
    struct link_map *agent_map = NULL;

    release_prepared_nvtx();
    if (nvtx_injection_names_other_tool() != 0) {
        nvtx_prepare_state = XPROBE_NVTX_PREPARE_OTHER_TOOL;
        return;
    }
    memset(&scan, 0, sizeof(scan));
    if (dladdr1(&nvtx_object_count, &agent, (void **)&agent_map, RTLD_DL_LINKMAP) != 0 &&
        agent_map != NULL) {
        scan.agent_base = (uintptr_t)agent_map->l_addr;
    }
    scan.candidates = calloc(XPROBE_NVTX_OBJECT_CAPACITY, sizeof(scan.candidates[0]));
    nvtx_prepared = calloc(XPROBE_NVTX_OBJECT_CAPACITY, sizeof(nvtx_prepared[0]));
    if (scan.candidates == NULL || nvtx_prepared == NULL) {
        free(scan.candidates);
        free(nvtx_prepared);
        nvtx_prepared = NULL;
        return;
    }
    (void)dl_iterate_phdr(collect_nvtx_candidate, &scan);
    for (uint32_t index = 0U; index < scan.count; ++index) {
        prepare_nvtx_object(&scan.candidates[index]);
        free(scan.candidates[index].name);
    }
    free(scan.candidates);
    nvtx_prepare_state = XPROBE_NVTX_PREPARE_READY;
}

static int nvtx_object_routed_at_startup(uintptr_t base)
{
    uint32_t count = atomic_load_explicit(&nvtx_startup_object_count, memory_order_acquire);

    for (uint32_t index = 0U; index < count; ++index) {
        if (nvtx_startup_objects[index] == base) {
            return 1;
        }
    }
    return 0;
}

static void fail_nvtx_attach(uint32_t reason)
{
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED, memory_order_relaxed);
    atomic_store_explicit(&stop_reason, reason, memory_order_relaxed);
}

/* Under flush_mutex: route what prepare_nvtx_libraries() found. */
static int attach_nvtx_libraries(void)
{
    int status = XPROBE_CUPTI_AGENT_READY;

    if (nvtx_prepare_state == XPROBE_NVTX_PREPARE_OTHER_TOOL) {
        fprintf(stderr,
                "xprobe CUPTI: NVTX_INJECTION64_PATH loads another NVTX tool; "
                "not attaching NVTX\n");
        nvtx_prepare_state = XPROBE_NVTX_PREPARE_NONE;
        fail_nvtx_attach(XPROBE_CUPTI_STOP_NVTX_OTHER_TOOL);
        return XPROBE_CUPTI_AGENT_UNAVAILABLE;
    }
    for (uint32_t index = 0U; index < nvtx_prepared_count; ++index) {
        struct xprobe_nvtx_prepared *entry = &nvtx_prepared[index];
        int published = 0;
        int result;

        if (nvtx_object_routed_at_startup(entry->identity.base) != 0) {
            remember_nvtx_object(&entry->identity, XPROBE_NVTX_OBJECT_ATTACHED);
            continue;
        }
        if (status != XPROBE_CUPTI_AGENT_READY) {
            continue;
        }
        /* An attach must be remembered, or a later ARM would pin and attach
         * the object again. */
        if (find_nvtx_object(&entry->identity) == NULL &&
            nvtx_object_count == XPROBE_NVTX_OBJECT_CAPACITY) {
            fprintf(stderr, "xprobe CUPTI: too many loaded objects; not attaching NVTX in %s\n",
                    entry->path != NULL ? entry->path : "a loaded library");
            continue;
        }
        result = route_nvtx_table((void *)entry->table, entry->version, 0U, &published);
        if (result == XPROBE_CUPTI_AGENT_READY) {
            remember_nvtx_object(&entry->identity, XPROBE_NVTX_OBJECT_ATTACHED);
            atomic_store_explicit(&nvtx_attached_online, 1, memory_order_release);
            /* The object keeps its pin while CUPTI routes it. */
            entry->handle = NULL;
            continue;
        }
        fprintf(stderr, "xprobe CUPTI: could not attach NVTX in %s\n",
                entry->path != NULL ? entry->path : "a loaded library");
        if (published != 0) {
            remember_nvtx_object(&entry->identity, XPROBE_NVTX_OBJECT_FAILED);
            entry->handle = NULL;
        }
        status = result;
    }
    /* The control thread releases the remaining pins after flush_mutex. */
    nvtx_prepare_state = XPROBE_NVTX_PREPARE_NONE;
    if (status != XPROBE_CUPTI_AGENT_READY &&
        atomic_load_explicit(&stop_reason, memory_order_relaxed) !=
            XPROBE_CUPTI_STOP_SUBSCRIBER_CONFLICT) {
        fail_nvtx_attach(XPROBE_CUPTI_STOP_NVTX_ATTACH_FAILED);
    }
    return status;
}

/* Control thread, before ARM takes flush_mutex for the capture: check the
 * session owns the Agent under the lock, then prepare outside it. Only the
 * control thread changes the owner, so the answer holds until ARM. */
static void prepare_nvtx_for_arm(const struct xprobe_cupti_control_request *request,
                                 pid_t peer_pid, unsigned long long peer_start_time)
{
    int owned_elsewhere;

    if (request->command != XPROBE_CUPTI_CONTROL_ARM || request_needs_nvtx(request) == 0 ||
        pthread_mutex_lock(&flush_mutex) != 0) {
        return;
    }
    owned_elsewhere = owned_by_another_session(peer_pid, peer_start_time);
    (void)pthread_mutex_unlock(&flush_mutex);
    if (owned_elsewhere == 0) {
        prepare_nvtx_libraries();
    }
}

/* Whether an ARM request asks for NVTX ranges. */
static int request_needs_nvtx(const struct xprobe_cupti_control_request *request)
{
    uint32_t count = request->filter_count < XPROBE_CUPTI_FILTER_COUNT
                         ? request->filter_count
                         : XPROBE_CUPTI_FILTER_COUNT;

    for (uint32_t index = 0U; index < count; ++index) {
        if (request->filters[index].record_kind == XPROBE_CUPTI_NVTX_RANGE_START ||
            request->filters[index].record_kind == XPROBE_CUPTI_NVTX_RANGE_END) {
            return 1;
        }
    }
    return 0;
}
