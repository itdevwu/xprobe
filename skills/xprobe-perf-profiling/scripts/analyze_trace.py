#!/usr/bin/env python3
"""Summarize bounded xprobe Event JSONL artifacts.

For one artifact the report gives each GPU's time budget (busy, idle, compute,
communication, transfers), kernel launch-geometry and duration distributions,
memcpy bandwidth and memory-type splits, NVTX range totals, device idle gaps,
stream gaps with concurrent activity on other streams, optional measurement
outliers, and vertical time slices. With `--diff` on two traces it diffs
separate captures (different batch sizes, configs, or before/after edits). With
several traces and no `--diff` it compares per-GPU budgets over the window they
share on one host. Everything is descriptive, not causal.
"""

import argparse
import collections
import datetime
import hashlib
import json
import math
import pathlib
import re
import sys


ANALYSIS_VERSION = "1.9"
DEFAULT_TINY_KERNEL_US = 10.0
DEFAULT_SMALL_MEMCPY_BYTES = 1024

ACTIVITY_TYPES = {
    "gpu_kernel_start": ("kernel", "start"),
    "gpu_kernel_end": ("kernel", "end"),
    "gpu_memcpy_start": ("memcpy", "start"),
    "gpu_memcpy_end": ("memcpy", "end"),
    "gpu_memset_start": ("memset", "start"),
    "gpu_memset_end": ("memset", "end"),
    # A whole CUDA Graph replay under graph tracing (cuda:graph_*).
    "gpu_graph_start": ("graph", "start"),
    "gpu_graph_end": ("graph", "end"),
}


def percentile(values: list[int], percent: int) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(percent * len(ordered) / 100))
    return ordered[rank - 1]


def duration_summary(values: list[int]) -> dict:
    if not values:
        return {
            "count": 0,
            "total_ns": 0,
            "min_ns": None,
            "p50_ns": None,
            "p95_ns": None,
            "max_ns": None,
        }
    return {
        "count": len(values),
        "total_ns": sum(values),
        "min_ns": min(values),
        "p50_ns": percentile(values, 50),
        "p95_ns": percentile(values, 95),
        "max_ns": max(values),
    }


def interval_union_ns(intervals: list[tuple[int, int]]) -> int:
    if not intervals:
        return 0
    ordered = sorted(intervals)
    union = 0
    current_start, current_end = ordered[0]
    for start, end in ordered[1:]:
        if start <= current_end:
            current_end = max(current_end, end)
        else:
            union += current_end - current_start
            current_start, current_end = start, end
    return union + current_end - current_start


def dimensions(cuda: dict, field: str) -> tuple[int, int, int] | None:
    value = cuda.get(field)
    if value is None:
        return None
    return (value["x"], value["y"], value["z"])


def dimension_product(value: tuple[int, int, int] | None) -> int | None:
    if value is None:
        return None
    return value[0] * value[1] * value[2]


def activity_name(kind: str, cuda: dict) -> str:
    if kind == "kernel":
        return cuda.get("kernel_name") or "<unknown>"
    if kind == "memcpy":
        return cuda.get("memcpy_kind") or "unknown"
    if kind == "graph":
        return "graph"
    return "memset"


def activity_key(kind: str, event: dict) -> tuple:
    cuda = event.get("cuda") or {}
    return (
        kind,
        event.get("pid"),
        cuda.get("device_id"),
        cuda.get("context_id"),
        cuda.get("stream_id"),
        cuda.get("correlation_id"),
        activity_name(kind, cuda),
    )


# Communication kernels are recognized by name; a heuristic that holds for
# NCCL builds and can be overridden with --comm-kernel.
DEFAULT_COMM_KERNEL = r"nccl"


def pair_activities(events: list[dict]) -> tuple[list[dict], int, int]:
    boundaries = []
    for event in events:
        activity = ACTIVITY_TYPES.get(event.get("event_type"))
        # A start known only as running at STOP never pairs; it stays a
        # busy marker that runs to the end of the capture.
        if activity is not None and not (event.get("attributes") or {}).get("start_unknown"):
            kind, boundary = activity
            boundaries.append((event["timestamp_ns"], boundary != "start", kind, boundary, event))
    boundaries.sort(key=lambda item: (item[0], item[1]))

    starts: dict[tuple, collections.deque] = collections.defaultdict(collections.deque)
    intervals = []
    unmatched_ends = 0
    for _, _, kind, boundary, event in boundaries:
        key = activity_key(kind, event)
        if boundary == "start":
            starts[key].append(event)
            continue
        if not starts[key]:
            unmatched_ends += 1
            continue
        start = starts[key].popleft()
        if start["clock_domain"] != event["clock_domain"]:
            raise ValueError(
                f"activity pair {start.get('event_id')} / {event.get('event_id')} "
                "uses different clock domains"
            )
        start_ns = start["timestamp_ns"]
        end_ns = event["timestamp_ns"]
        if end_ns < start_ns:
            raise ValueError(
                f"activity pair {start.get('event_id')} / {event.get('event_id')} "
                "has a negative duration"
            )
        cuda = start.get("cuda") or {}
        attributes = start.get("attributes") or {}
        intervals.append(
            {
                "kind": kind,
                "name": activity_name(kind, cuda),
                # The paired records themselves, so edge handling never
                # confuses two activities that share a timestamp.
                "events": (id(start), id(event)),
                "pid": start.get("pid"),
                "clock_domain": start["clock_domain"],
                "device_id": cuda.get("device_id"),
                "context_id": cuda.get("context_id"),
                "stream_id": cuda.get("stream_id"),
                "start_ns": start_ns,
                "end_ns": end_ns,
                "duration_ns": end_ns - start_ns,
                "grid": dimensions(cuda, "grid"),
                "block": dimensions(cuda, "block"),
                "resources": cuda.get("kernel_resources")
                or (event.get("cuda") or {}).get("kernel_resources"),
                "bytes": cuda.get("bytes"),
                "src_memory": attributes.get("src_memory"),
                "dst_memory": attributes.get("dst_memory"),
                "graph_id": attributes.get("graph_id"),
            }
        )
    unmatched_starts = sum(len(queue) for queue in starts.values())
    return intervals, unmatched_starts, unmatched_ends


def boundary_intervals(
    events: list[dict], intervals: list[dict], window: tuple[int, int] | None = None
) -> list[dict]:
    """Activity the capture saw only one boundary of, stretched to the edge
    of the capture: the manifest's window on the host clock, else the first or
    last event of its clock domain."""
    paired = {identity for interval in intervals for identity in interval["events"]}
    clocks = collections.defaultdict(list)
    for event in events:
        clocks[event.get("clock_domain")].append(event["timestamp_ns"])
    edges = {clock: (min(times), max(times)) for clock, times in clocks.items()}
    partial = []
    for event in events:
        activity = ACTIVITY_TYPES.get(event.get("event_type"))
        if activity is None or id(event) in paired:
            continue
        kind, boundary = activity
        cuda = event.get("cuda") or {}
        first, last = edges[event.get("clock_domain")]
        if window is not None and event.get("clock_domain") in HOST_CLOCKS:
            first, last = min(first, window[0]), max(last, window[1])
        start, end = (event["timestamp_ns"], last) if boundary == "start" else (first, event["timestamp_ns"])
        partial.append(
            {
                "kind": kind,
                "name": activity_name(kind, cuda),
                "pid": event.get("pid"),
                "clock_domain": event.get("clock_domain"),
                "device_id": cuda.get("device_id"),
                "context_id": cuda.get("context_id"),
                "stream_id": cuda.get("stream_id"),
                "start_ns": start,
                "end_ns": end,
                "partial": True,
            }
        )
    return partial


def union(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merged, sorted intervals."""
    merged = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def covered_ns(intervals: list[tuple[int, int]]) -> int:
    return sum(end - start for start, end in intervals)


def subtract(base: list[tuple[int, int]], cut: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Parts of merged `base` intervals not covered by merged `cut`, in one
    pass over both sorted lists."""
    remaining = []
    index = 0
    for start, end in base:
        cursor = start
        while index < len(cut) and cut[index][1] <= cursor:
            index += 1
        scan = index
        while scan < len(cut) and cut[scan][0] < end:
            cut_start, cut_end = cut[scan]
            if cut_start > cursor:
                remaining.append((cursor, cut_start))
            cursor = max(cursor, cut_end)
            if cut_end >= end:
                break
            scan += 1
        if cursor < end:
            remaining.append((cursor, end))
    return remaining


def clip(intervals: list[tuple[int, int]], window: tuple[int, int] | None) -> list[tuple[int, int]]:
    if window is None:
        return intervals
    return [
        (max(start, window[0]), min(end, window[1]))
        for start, end in intervals
        if end > window[0] and start < window[1]
    ]


def gaps_between(busy: list[tuple[int, int]], limit: int) -> list[dict]:
    gaps = [
        {"start_ns": previous[1], "end_ns": current[0], "gap_ns": current[0] - previous[1]}
        for previous, current in zip(busy, busy[1:])
    ]
    return top(gaps, "gap_ns", limit)


def device_budgets(
    intervals: list[dict],
    uuids: dict,
    comm_kernel: re.Pattern,
    limit: int,
    window: tuple[int, int] | None = None,
) -> list[dict]:
    """Each GPU's time budget per process and clock domain.

    `busy` is the union of every kernel, copy, memset, and whole CUDA Graph
    replay; `compute` of kernels that are not communication; `graph` of
    graph replays, whose kernels graph tracing does not report;
    `communication_only` is time when only communication kernels ran, which
    on a collective is often a rank waiting for its peers. Inside `window`
    the budgets are clipped to it.
    """
    grouped = collections.defaultdict(list)
    for interval in intervals:
        if interval["device_id"] is None:
            continue
        grouped[(interval["pid"], interval["device_id"], interval["clock_domain"])].append(interval)
    rows = []
    for (pid, device, clock), group in sorted(grouped.items(), key=lambda item: str(item[0])):
        def merged(predicate):
            return union(clip([(item["start_ns"], item["end_ns"]) for item in group if predicate(item)], window))

        busy = merged(lambda item: True)
        compute = merged(lambda item: item["kind"] == "kernel" and not comm_kernel.search(item["name"]))
        communication = merged(lambda item: item["kind"] == "kernel" and comm_kernel.search(item["name"]))
        transfer = merged(lambda item: item["kind"] in ("memcpy", "memset"))
        graph = merged(lambda item: item["kind"] == "graph")
        if window is not None:
            span = window
        elif busy:
            span = (busy[0][0], busy[-1][1])
        else:
            continue
        span_ns = span[1] - span[0]
        rows.append(
            {
                "pid": pid,
                "device_id": device,
                "uuid": uuids.get((pid, device)),
                "clock_domain": clock,
                "span": {"start_ns": span[0], "end_ns": span[1], "ns": span_ns},
                "busy_ns": covered_ns(busy),
                "idle_ns": span_ns - covered_ns(busy),
                "compute_ns": covered_ns(compute),
                "communication_ns": covered_ns(communication),
                "communication_only_ns": covered_ns(subtract(communication, compute)),
                "summed_activity_ns": sum(
                    end - start
                    for start, end in clip(
                        [(item["start_ns"], item["end_ns"]) for item in group if not item.get("partial")],
                        window,
                    )
                ),
                "transfer_ns": covered_ns(transfer),
                "graph_ns": covered_ns(graph),
                "partial_activities": sum(1 for item in group if item.get("partial")),
                "top_idle_gaps": gaps_between(busy, limit),
                "top_compute_gaps": gaps_between(compute, limit),
            }
        )
    return rows


def selector_hint(name: str, names: list[str]) -> dict | None:
    if name == "<unknown>":
        return None
    escaped = re.escape(name)
    if len(name) < 128:
        regex = f"^{escaped}$"
        scope = "exact_name"
    else:
        alternatives = [candidate for candidate in names if candidate != name]
        candidates = []
        for length in range(min(16, len(name)), min(127, len(name)) + 1):
            prefix = name[:length]
            if all(not candidate.startswith(prefix) for candidate in alternatives):
                candidates.append((length, f"^{re.escape(prefix)}.*", "prefix"))
                break
            suffix = name[-length:]
            if all(not candidate.endswith(suffix) for candidate in alternatives):
                candidates.append((length, f".*{re.escape(suffix)}$", "suffix"))
                break
        if not candidates:
            return None
        _, regex, filter_kind = min(candidates)
        scope = f"{filter_kind}_unique_in_capture"
    return {
        "name_regex": regex,
        "scope": scope,
        "start_selector": f"cuda:kernel_start:name~{regex}",
        "end_selector": f"cuda:kernel_end:name~{regex}",
    }


def dimensions_object(value: tuple[int, int, int] | None) -> dict | None:
    if value is None:
        return None
    return {"x": value[0], "y": value[1], "z": value[2]}


# Allocation units the CUDA occupancy calculator uses and the driver does not
# report, by compute capability major: registers per warp are allocated in
# 256-register units and shared memory per block in 256- (7.x) or 128-byte
# units. Registers are split across four SM sub-partitions.
ALLOCATION_UNITS = {
    7: {"registers": 256, "shared_memory": 256},
    8: {"registers": 256, "shared_memory": 128},
    9: {"registers": 256, "shared_memory": 128},
    10: {"registers": 256, "shared_memory": 128},
    11: {"registers": 256, "shared_memory": 128},
    12: {"registers": 256, "shared_memory": 128},
}
REGISTER_SUBPARTITIONS = 4


def round_up(value: int, unit: int) -> int:
    return -(-value // unit) * unit


def theoretical_occupancy(
    block: tuple | None, resources: dict | None, limits: dict | None
) -> tuple[dict | None, str | None]:
    """Resident blocks per SM from a launch's block size and resources and
    the device's limits, the way the CUDA occupancy calculator counts them.
    Thread block clusters and other launch attributes are not modeled."""
    if resources is None:
        return None, "no kernel_resources on the kernel events"
    if limits is None:
        return None, "no device limits in the capture manifest"
    if block is None:
        return None, "no block dimensions on the kernel events"
    major, minor = limits["compute_capability_major"], limits["compute_capability_minor"]
    units = ALLOCATION_UNITS.get(major)
    if units is None:
        return None, f"no allocation units for compute capability {major}.{minor}"
    warp = limits["warp_size"]
    threads = dimension_product(block)
    if not threads or not warp or not limits["max_threads_per_multiprocessor"]:
        return None, "zero threads per block, warp size, or threads per SM"
    warps_per_block = -(-threads // warp)
    max_warps = limits["max_threads_per_multiprocessor"] // warp
    by_warps = max_warps // warps_per_block
    # A resource the launch does not use limits nothing (None).
    registers = resources["registers_per_thread"]
    by_registers = None
    if registers:
        per_warp = round_up(registers * warp, units["registers"])
        per_partition = limits["max_registers_per_multiprocessor"] // REGISTER_SUBPARTITIONS
        by_registers = (per_partition // per_warp) * REGISTER_SUBPARTITIONS // warps_per_block
    shared_per_block = round_up(
        resources["static_shared_memory_bytes"]
        + resources["dynamic_shared_memory_bytes"]
        + limits["reserved_shared_memory_per_block"],
        units["shared_memory"],
    )
    executed = resources.get("shared_memory_executed_bytes")
    shared_per_sm = executed or limits["max_shared_memory_per_multiprocessor"]
    by_shared = shared_per_sm // shared_per_block if shared_per_block else None
    block_limits = {
        "warps": by_warps,
        "blocks": limits["max_blocks_per_multiprocessor"],
        "registers": by_registers,
        "shared_memory": by_shared,
    }
    blocks = min(value for value in block_limits.values() if value is not None)
    return {
        "compute_capability": f"{major}.{minor}",
        "blocks_per_sm": blocks,
        "warps_per_block": warps_per_block,
        "active_warps_per_sm": blocks * warps_per_block,
        "max_warps_per_sm": max_warps,
        "occupancy": round(blocks * warps_per_block / max_warps, 6) if max_warps else None,
        "limited_by": sorted(name for name, value in block_limits.items() if value == blocks),
        # From compute capability 9.0, blocks using many named barriers can
        # be limited further; CUPTI does not report the barrier count.
        "block_limits": block_limits,
        "shared_memory_per_block_bytes": shared_per_block,
        "shared_memory_per_sm_bytes": shared_per_sm,
        "shared_memory_per_sm_source": "executed" if executed else "device_maximum",
    }, None


def resources_key(resources: dict | None) -> tuple | None:
    return None if resources is None else tuple(sorted(resources.items()))


def occupancy_summary(kernels: list[dict], estimates: list[tuple[dict, dict | None, str | None]]) -> dict:
    """Kernel time by what limits its theoretical occupancy, and kernels that
    use local memory, over the kernels whose resources are known."""
    total = sum(item["duration_ns"] for item in kernels)
    by_limiter: dict[str, int] = collections.defaultdict(int)
    unavailable: dict[str, int] = collections.defaultdict(int)
    estimated_ns = 0
    for interval, estimate, reason in estimates:
        if estimate is None:
            unavailable[reason] += 1
            continue
        estimated_ns += interval["duration_ns"]
        for limiter in estimate["limited_by"]:
            by_limiter[limiter] += interval["duration_ns"]
    local = [
        item for item in kernels
        if item["resources"] and item["resources"]["local_memory_per_thread_bytes"] > 0
    ]
    local_ns = sum(item["duration_ns"] for item in local)
    return {
        "estimated_count": len(estimates) - sum(unavailable.values()),
        "estimated_time_share": round(estimated_ns / total, 6) if total else None,
        # A kernel limited by two resources counts under both.
        "time_share_by_limiter": {
            name: round(ns / estimated_ns, 6) for name, ns in sorted(by_limiter.items())
        } if estimated_ns else {},
        "unavailable": dict(sorted(unavailable.items())),
        "local_memory": {
            "count": len(local),
            "total_ns": local_ns,
            "time_share": round(local_ns / total, 6) if total else None,
        },
    }


def kernel_report(
    intervals: list[dict],
    *,
    tiny_kernel_ns: int = round(DEFAULT_TINY_KERNEL_US * 1_000),
    sm_count: int | None = None,
    sm_count_source: str = "--sm-count",
    device_limits: dict | None = None,
) -> dict:
    device_limits = device_limits or {}
    kernels = [interval for interval in intervals if interval["kind"] == "kernel"]
    names = sorted({interval["name"] for interval in kernels})
    total = sum(interval["duration_ns"] for interval in kernels)
    grouped = collections.defaultdict(list)
    for interval in kernels:
        grouped[interval["name"]].append(interval)

    def limits_of(interval: dict) -> dict | None:
        return device_limits.get((interval["pid"], interval["device_id"]))

    estimates = []
    reports = []
    for name, group in grouped.items():
        variants = collections.defaultdict(list)
        for interval in group:
            limits = limits_of(interval)
            key = (
                interval["grid"],
                interval["block"],
                resources_key(interval["resources"]),
                None if limits is None else tuple(sorted(limits.items())),
            )
            variants[key].append(interval["duration_ns"])
            estimate, reason = theoretical_occupancy(interval["block"], interval["resources"], limits)
            estimates.append((interval, estimate, reason))
        reports.append(
            {
                "name": name,
                "duration": duration_summary([item["duration_ns"] for item in group]),
                "summed_kernel_time_share": round(
                    sum(item["duration_ns"] for item in group) / total, 6
                )
                if total
                else None,
                "selector_hint": selector_hint(name, names),
                "launch_variants": [
                    launch_variant(grid, block, resources, limits, durations)
                    for (grid, block, resources, limits), durations in sorted(
                        variants.items(), key=lambda item: repr(item[0])
                    )
                ],
            }
        )
    reports.sort(key=lambda item: (-item["duration"]["total_ns"], item["name"]))
    kernel_intervals = [(item["start_ns"], item["end_ns"]) for item in kernels]
    busy = interval_union_ns(kernel_intervals)
    short = [item for item in kernels if item["duration_ns"] < tiny_kernel_ns]
    short_ns = sum(item["duration_ns"] for item in short)
    under_sm = None
    if sm_count is not None:
        with_grid = [item for item in kernels if item["grid"] is not None]
        with_grid_ns = sum(item["duration_ns"] for item in with_grid)
        below = [item for item in with_grid if dimension_product(item["grid"]) < sm_count]
        below_ns = sum(item["duration_ns"] for item in below)
        under_sm = {
            "sm_count": sm_count,
            "sm_count_source": sm_count_source,
            "with_grid_count": len(with_grid),
            "count": len(below),
            "total_ns": below_ns,
            "count_share": round(len(below) / len(with_grid), 6) if with_grid else None,
            "time_share": round(below_ns / with_grid_ns, 6) if with_grid_ns else None,
        }
    return {
        "duration": duration_summary([item["duration_ns"] for item in kernels]),
        "busy_union_ns": busy,
        "overlap_factor": round(total / busy, 6) if busy else None,
        "short_kernels": {
            "threshold_ns": tiny_kernel_ns,
            "count": len(short),
            "total_ns": short_ns,
            "count_share": round(len(short) / len(kernels), 6) if kernels else None,
            "time_share": round(short_ns / total, 6) if total else None,
        },
        "under_sm_grid": under_sm,
        "theoretical_occupancy": occupancy_summary(kernels, estimates),
        "by_name": reports,
    }


def launch_variant(grid, block, resources, limits, durations: list[int]) -> dict:
    resources = None if resources is None else dict(resources)
    estimate, reason = theoretical_occupancy(
        block, resources, None if limits is None else dict(limits)
    )
    return {
        "grid": dimensions_object(grid),
        "block": dimensions_object(block),
        "grid_blocks": dimension_product(grid),
        "threads_per_block": dimension_product(block),
        "resources": resources,
        "theoretical_occupancy": estimate,
        "occupancy_unavailable": reason,
        "duration": duration_summary(durations),
    }


def bandwidth(group: list[dict]) -> dict:
    """Achieved copy bandwidth over the summed copy time (bytes per ns = GB/s)."""
    total_bytes = sum(item["bytes"] or 0 for item in group)
    total_ns = sum(item["duration_ns"] for item in group)
    return {
        "total_bytes": total_bytes,
        "avg_bytes": round(total_bytes / len(group), 1) if group else None,
        "bandwidth_gbps": round(total_bytes / total_ns, 3) if total_ns else None,
    }


def graph_report(intervals: list[dict]) -> dict:
    """Whole CUDA Graph replays per graph_id (graph tracing only)."""
    by_graph = collections.defaultdict(list)
    for item in intervals:
        if item["kind"] == "graph":
            by_graph[item["graph_id"]].append(item["duration_ns"])
    return {
        "duration": duration_summary([value for values in by_graph.values() for value in values]),
        "by_graph": [
            {"graph_id": graph_id, **duration_summary(durations)}
            for graph_id, durations in sorted(by_graph.items(), key=lambda item: -sum(item[1]))
        ],
    }


def memcpy_report(
    intervals: list[dict],
    *,
    small_memcpy_bytes: int = DEFAULT_SMALL_MEMCPY_BYTES,
) -> dict:
    copies = [interval for interval in intervals if interval["kind"] == "memcpy"]
    grouped = collections.defaultdict(list)
    by_memory = collections.defaultdict(list)
    for interval in copies:
        grouped[interval["name"]].append(interval)
        by_memory[
            (interval["name"], interval.get("src_memory"), interval.get("dst_memory"))
        ].append(interval)
    total_ns = sum(item["duration_ns"] for item in copies)
    small = [
        item
        for item in copies
        if item["bytes"] is not None and item["bytes"] <= small_memcpy_bytes
    ]
    small_ns = sum(item["duration_ns"] for item in small)
    return {
        "duration": duration_summary([item["duration_ns"] for item in copies]),
        **bandwidth(copies),
        "small_copies": {
            "threshold_bytes": small_memcpy_bytes,
            "count": len(small),
            "total_bytes": sum(item["bytes"] for item in small),
            "total_ns": small_ns,
            "count_share": round(len(small) / len(copies), 6) if copies else None,
            "time_share": round(small_ns / total_ns, 6) if total_ns else None,
        },
        "by_kind": [
            {
                "kind": kind,
                "duration": duration_summary([item["duration_ns"] for item in group]),
                **bandwidth(group),
            }
            for kind, group in sorted(grouped.items())
        ],
        "by_memory": [
            {
                "kind": kind,
                "src_memory": src_memory,
                "dst_memory": dst_memory,
                "duration": duration_summary([item["duration_ns"] for item in group]),
                **bandwidth(group),
            }
            for (kind, src_memory, dst_memory), group in sorted(
                by_memory.items(),
                key=lambda item: (
                    -sum(entry["duration_ns"] for entry in item[1]),
                    item[0][0],
                    item[0][1] or "",
                    item[0][2] or "",
                ),
            )
        ],
    }


def nvtx_report(events: list[dict]) -> dict:
    """Pair NVTX range boundaries in time order and summarize by (domain, name, kind)."""
    boundaries = []
    for event in events:
        event_type = event.get("event_type")
        if event_type in ("nvtx_range_start", "nvtx_range_end"):
            boundaries.append(
                (
                    event["timestamp_ns"],
                    event_type != "nvtx_range_start",
                    event.get("sequence", 0),
                    event_type,
                    event,
                )
            )
    boundaries.sort(key=lambda item: (item[0], item[1], item[2]))
    starts: dict[tuple, collections.deque] = collections.defaultdict(collections.deque)
    paired = []
    unmatched_ends = 0
    for _, _, _, event_type, event in boundaries:
        nvtx = event.get("nvtx") or {}
        key = (
            event.get("pid"),
            nvtx.get("range_kind"),
            nvtx.get("range_id"),
            nvtx.get("domain"),
            nvtx.get("name"),
        )
        if event_type == "nvtx_range_start":
            starts[key].append(event)
            continue
        if not starts[key]:
            unmatched_ends += 1
            continue
        start = starts[key].popleft()
        duration_ns = event["timestamp_ns"] - start["timestamp_ns"]
        if duration_ns < 0:
            raise ValueError(
                f"NVTX pair {start.get('event_id')} / {event.get('event_id')} has a negative duration"
            )
        paired.append(
            {
                "domain": nvtx.get("domain"),
                "name": nvtx.get("name") or "<unknown>",
                "range_kind": nvtx.get("range_kind"),
                "duration_ns": duration_ns,
            }
        )
    unmatched_starts = sum(len(queue) for queue in starts.values())
    grouped = collections.defaultdict(list)
    for item in paired:
        grouped[(item["domain"], item["name"], item["range_kind"])].append(item["duration_ns"])
    by_name = [
        {
            "domain": domain,
            "name": name,
            "range_kind": range_kind,
            "duration": duration_summary(durations),
        }
        for (domain, name, range_kind), durations in sorted(
            grouped.items(),
            key=lambda item: (-sum(item[1]), item[0][0] or "", item[0][1], item[0][2] or ""),
        )
    ]
    return {
        "paired_ranges": len(paired),
        "unmatched_starts": unmatched_starts,
        "unmatched_ends": unmatched_ends,
        "duration": duration_summary([item["duration_ns"] for item in paired]),
        "by_name": by_name,
    }


def gap_entry(previous: dict, current: dict) -> dict:
    return {
        "start_ns": previous["end_ns"],
        "end_ns": current["start_ns"],
        "gap_ns": current["start_ns"] - previous["end_ns"],
        "after": previous["name"],
        "before": current["name"],
    }


def top(entries: list[dict], key: str, limit: int) -> list[dict]:
    return sorted(entries, key=lambda item: (-item[key], item["start_ns"]))[:limit]


def device_idle_gaps(intervals: list[dict], limit: int) -> list[dict]:
    """Largest spans with no captured activity on a device: GPU bubbles.

    Activity is compared only within one process and clock domain."""
    grouped = collections.defaultdict(list)
    for interval in intervals:
        grouped[(interval["pid"], interval["device_id"], interval["clock_domain"])].append(interval)
    gaps = []
    for (pid, device, clock), group in grouped.items():
        ordered = sorted(group, key=lambda item: (item["start_ns"], item["end_ns"]))
        busy_until = ordered[0]
        for current in ordered[1:]:
            if current["start_ns"] > busy_until["end_ns"]:
                gaps.append(
                    {
                        "pid": pid,
                        "device_id": device,
                        "clock_domain": clock,
                        **gap_entry(busy_until, current),
                    }
                )
            if current["end_ns"] > busy_until["end_ns"]:
                busy_until = current
    return top(gaps, "gap_ns", limit)


def stream_report(intervals: list[dict], top_gaps: int) -> list[dict]:
    grouped = collections.defaultdict(list)
    by_device = collections.defaultdict(list)
    for interval in intervals:
        key = (
            interval["pid"],
            interval["device_id"],
            interval["context_id"],
            interval["stream_id"],
            interval["clock_domain"],
        )
        grouped[key].append(interval)
        by_device[(interval["pid"], interval["device_id"], interval["clock_domain"])].append(interval)

    reports = []
    for (pid, device, context, stream, clock), group in grouped.items():
        kernels = sorted(
            (item for item in group if item["kind"] == "kernel" and not item.get("partial")),
            key=lambda item: (item["start_ns"], item["end_ns"]),
        )
        overlaps = [
            previous["end_ns"] - current["start_ns"]
            for previous, current in zip(kernels, kernels[1:])
            if current["start_ns"] < previous["end_ns"]
        ]
        # A stream gap is time no kernel, copy, or memset ran on the stream,
        # including one still running from earlier or across a capture edge.
        gaps = []
        gap_entries = []
        ordered = sorted(group, key=lambda item: (item["start_ns"], item["end_ns"]))
        busy_until = ordered[0]
        for current in ordered[1:]:
            if current["start_ns"] > busy_until["end_ns"]:
                gaps.append(current["start_ns"] - busy_until["end_ns"])
                gap_entries.append(gap_entry(busy_until, current))
            if current["end_ns"] > busy_until["end_ns"]:
                busy_until = current
        ranked_gaps = top(gap_entries, "gap_ns", top_gaps)
        other_activities = [
            item
            for item in by_device[(pid, device, clock)]
            if item["stream_id"] != stream or item["context_id"] != context
        ]
        for entry in ranked_gaps:
            g_start, g_end = entry["start_ns"], entry["end_ns"]
            concurrent_spans = []
            concurrent = []
            for item in other_activities:
                o_start = max(item["start_ns"], g_start)
                o_end = min(item["end_ns"], g_end)
                if o_end > o_start:
                    concurrent_spans.append((o_start, o_end))
                    concurrent.append(
                        {
                            "stream_id": item["stream_id"],
                            "kind": item["kind"],
                            "name": item["name"],
                            "grid_blocks": dimension_product(item.get("grid")),
                            "overlap_ns": o_end - o_start,
                        }
                    )
            concurrent.sort(
                key=lambda item: (
                    -item["overlap_ns"],
                    item["stream_id"] if item["stream_id"] is not None else -1,
                    item["name"],
                )
            )
            entry["other_streams_busy_ns"] = covered_ns(union(concurrent_spans))
            entry["concurrent_other_streams"] = concurrent[:5]
        reports.append(
            {
                "pid": pid,
                "device_id": device,
                "context_id": context,
                "stream_id": stream,
                "clock_domain": clock,
                "event_counts": dict(
                    sorted(collections.Counter(item["kind"] for item in group).items())
                ),
                "summed_activity_ns": sum(item.get("duration_ns", 0) for item in group),
                "busy_union_ns": interval_union_ns(
                    [(item["start_ns"], item["end_ns"]) for item in group]
                ),
                "gaps": duration_summary(gaps),
                "adjacent_kernel_overlaps": duration_summary(overlaps),
                "top_gaps": ranked_gaps,
            }
        )
    reports.sort(
        key=lambda item: (
            item["pid"] if item["pid"] is not None else -1,
            item["device_id"] if item["device_id"] is not None else -1,
            item["context_id"] if item["context_id"] is not None else -1,
            item["stream_id"] if item["stream_id"] is not None else -1,
            item["clock_domain"],
        )
    )
    return reports


def load_events(path: pathlib.Path) -> list[dict]:
    events = []
    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            event = json.loads(line)
            if event.get("schema_version") != "2.0":
                raise ValueError(
                    f"{path}:{line_number}: expected schema_version 2.0"
                )
            events.append(event)
    if not events:
        raise ValueError(f"{path}: trace contains no events")
    return events


def event_label(event: dict) -> str | None:
    cuda = event.get("cuda") or {}
    host = event.get("host") or {}
    nvtx = event.get("nvtx") or {}
    attributes = event.get("attributes") or {}
    return (
        cuda.get("kernel_name")
        or attributes.get("cuda_api_name")
        or nvtx.get("name")
        or host.get("symbol_demangled")
        or host.get("symbol")
        or cuda.get("memcpy_kind")
    )


def comparable_clocks(domains: set) -> set:
    """Clock domains whose timestamps compare with these."""
    return HOST_CLOCKS if domains <= HOST_CLOCKS else domains


def slice_events(
    events: list[dict],
    start_ns: int,
    end_ns: int,
    limit: int,
    pid: object = None,
    clocks: set | None = None,
) -> dict:
    """Events inside [start_ns, end_ns], in time order, bounded by limit; a
    gap or outlier keeps only its own process and comparable clocks."""
    inside = sorted(
        (
            event
            for event in events
            if start_ns <= event["timestamp_ns"] <= end_ns
            and (pid is None or event.get("pid") == pid)
            and (clocks is None or event.get("clock_domain") in clocks)
        ),
        key=lambda event: (event["timestamp_ns"], event.get("sequence", 0)),
    )
    rows = []
    for event in inside[:limit]:
        cuda = event.get("cuda") or {}
        rows.append(
            {
                "timestamp_ns": event["timestamp_ns"],
                "offset_ns": event["timestamp_ns"] - start_ns,
                "event_type": event["event_type"],
                "name": event_label(event),
                "pid": event.get("pid"),
                "tid": event.get("tid"),
                "stream_id": cuda.get("stream_id"),
                "correlation_id": cuda.get("correlation_id"),
                "event_id": event.get("event_id"),
            }
        )
    return {
        "start_ns": start_ns,
        "end_ns": end_ns,
        "events": rows,
        "total_events": len(inside),
        "truncated": len(inside) > limit,
        "counts_by_type": dict(
            sorted(collections.Counter(event["event_type"] for event in inside).items())
        ),
    }


HOST_CLOCKS = {"host_monotonic", "cupti_normalized_to_host_monotonic"}


def json_lines(path: pathlib.Path):
    """(line number, record) for each non-empty line, read one line at a time."""
    with path.open() as stream:
        for number, line in enumerate(stream, 1):
            if line.strip():
                yield number, json.loads(line)


def keep_sample(sample: dict, pids: set, start_ns: int, end_ns: int, other: list) -> bool:
    if not start_ns <= sample["timestamp_ns"] <= end_ns:
        return False
    if sample.get("pid") not in pids:
        other[0] += 1
        return False
    return True


def load_python_samples(
    path: pathlib.Path, pids: set, start_ns: int, end_ns: int
) -> tuple[list[dict], int]:
    """Samples from `measure --python-sample` inside the window, and how many
    samples in the window came from other processes."""
    samples, other = [], [0]
    for number, record in json_lines(path):
        if not isinstance(record, dict) or "timestamp_ns" not in record or "frames" not in record:
            raise ValueError(f"{path}:{number}: not a Python sample record")
        if keep_sample(record, pids, start_ns, end_ns, other):
            samples.append(record)
    return samples, other[0]


def load_cpu_samples(
    path: pathlib.Path, pids: set, start_ns: int, end_ns: int
) -> tuple[dict, list[dict], int]:
    """Stacks (as frame lists) and samples from `measure --cpu-sample` inside
    the window, and how many samples in the window came from other processes."""
    frames, stacks, samples, other = {}, {}, [], [0]
    for number, record in json_lines(path):
        if not isinstance(record, dict):
            raise ValueError(f"{path}:{number}: not a CPU sample record")
        if "timestamp_ns" in record and "cpu_ns" in record:
            if record["stack"] not in stacks:
                raise ValueError(f"{path}:{number}: stack {record['stack']} was not written before")
            if keep_sample(record, pids, start_ns, end_ns, other):
                samples.append(record)
        elif "addresses" in record and "stack" in record:
            missing = [address for address in record["addresses"] if address not in frames]
            if missing:
                raise ValueError(f"{path}:{number}: frame {missing[0]} was not written before")
            stacks[record["stack"]] = record["addresses"]
        elif "address" in record and "language" in record:
            frames[record["address"]] = record
        else:
            raise ValueError(f"{path}:{number}: not a CPU sample record")
    used = {sample["stack"] for sample in samples}
    return (
        {stack: [frames[address] for address in stacks[stack]] for stack in used},
        samples,
        other[0],
    )


def native_label(frame: dict) -> str:
    module = (frame.get("module_path") or "").rsplit("/", 1)[-1]
    if frame.get("symbol"):
        return f"{frame['symbol']} ({module})" if module else frame["symbol"]
    if module and frame.get("file_offset") is not None:
        return f"{module}+0x{frame['file_offset']:x}"
    return f"0x{frame['address']:x}"


def cpu_slice(stacks: dict, inside: list[dict], limit: int = 10) -> dict:
    """On-CPU stacks from samples already cut to the window, by CPU time."""
    total = sum(sample["cpu_ns"] for sample in inside)
    by_stack = collections.Counter()
    counts = collections.Counter()
    threads = collections.Counter()
    for sample in inside:
        by_stack[sample["stack"]] += sample["cpu_ns"]
        counts[sample["stack"]] += 1
        threads[str(sample["tid"])] += sample["cpu_ns"]
    ranked = sorted(by_stack.items(), key=lambda item: (-item[1], item[0]))[:limit]
    return {
        "samples": len(inside),
        "cpu_ns": total,
        "stacks": [
            {
                "frames": [native_label(frame) for frame in stacks[stack]],
                "samples": counts[stack],
                "cpu_ns": cpu_ns,
                "proportion": round(cpu_ns / total, 6) if total else 0.0,
            }
            for stack, cpu_ns in ranked
        ],
        "threads": dict(sorted(threads.items())),
    }


def frame_label(frame: dict) -> str:
    return f"{frame['function']} ({frame['file']}:{frame['first_line']})"


def python_slice(inside: list[dict], limit: int = 10) -> dict:
    """Python stacks from samples already cut to the window."""
    gil = [sample for sample in inside if sample["gil"]]
    stacks = collections.Counter(
        tuple(frame_label(frame) for frame in sample["frames"]) for sample in gil
    )
    waits = collections.Counter(
        (
            sample["native"].get("syscall"),
            sample["native"].get("module"),
            sample["native"].get("symbol"),
        )
        for sample in inside
        if not sample["gil"] and sample.get("native")
    )
    return {
        "samples": len(inside),
        "gil_samples": len(gil),
        "gil_stacks": [
            {"frames": list(frames), "samples": count, "proportion": round(count / len(gil), 6)}
            for frames, count in sorted(stacks.items(), key=lambda item: (-item[1], item[0]))[:limit]
        ],
        "threads": dict(
            sorted(collections.Counter(str(sample.get("tid")) for sample in inside).items())
        ),
        "native_waits": [
            {"syscall": syscall, "module": module, "symbol": symbol, "samples": count}
            for (syscall, module, symbol), count in sorted(
                waits.items(), key=lambda item: (-item[1], tuple(map(str, item[0])))
            )[:limit]
        ],
    }


def measurement_outliers(path: pathlib.Path, limit: int) -> dict:
    """Slowest pairs from a measure result; full evidence when available."""
    result = json.loads(path.read_text())
    if result.get("ok") is not True:
        raise ValueError(f"{path}: not a successful measurement result")
    edges = result.get("edges")
    evidences = (
        [(edge["name"], edge["evidence"]) for edge in edges]
        if edges is not None
        else [(None, result["evidence"])]
    )
    outliers = []
    sources = set()
    for edge, evidence in evidences:
        if evidence.get("pairs") is not None:
            pairs = evidence["pairs"]
            sources.add("full_evidence")
        else:
            pairs = [exemplar["pair"] for exemplar in evidence.get("exemplars", [])]
            sources.add("rank_exemplars")
        for pair in pairs:
            start, end = pair["start"], pair["end"]
            outliers.append(
                {
                    "edge": edge,
                    "latency_ns": pair["latency_ns"],
                    "start_ns": start["timestamp_ns"],
                    "end_ns": end["timestamp_ns"],
                    "start_event": start.get("event_id"),
                    "end_event": end.get("event_id"),
                    "pid": start.get("pid"),
                    "tid": start.get("tid"),
                    "stream_id": (start.get("cuda") or {}).get("stream_id"),
                    "correlation_id": (start.get("cuda") or {}).get("correlation_id"),
                    "clock_domains": sorted(
                        {str(start.get("clock_domain")), str(end.get("clock_domain"))}
                    ),
                }
            )
    outliers.sort(key=lambda item: (-item["latency_ns"], item["start_ns"]))
    return {
        "input": str(path),
        "source": sorted(sources),
        "slowest": outliers[:limit],
    }


def load_manifest(path: pathlib.Path) -> dict | None:
    """The capture manifest written beside an artifact, if any. A manifest
    whose size or SHA-256 no longer matches the artifact describes other
    events and is an error, as it is for `measure --input`."""
    manifest_path = path.with_name(path.name + ".manifest.json")
    if not manifest_path.exists():
        return None
    manifest = json.loads(manifest_path.read_text())
    artifact = manifest.get("artifact") or {}
    data = path.read_bytes()
    if artifact.get("bytes") != len(data) or artifact.get("sha256") != hashlib.sha256(data).hexdigest():
        raise ValueError(
            f"{manifest_path} describes a different artifact than {path}; "
            "delete the stale manifest to analyze the events without it"
        )
    return manifest


def manifest_window(manifest: dict | None) -> tuple[int, int] | None:
    if manifest is None:
        return None
    return manifest["window"]["start_ns"], manifest["window"]["end_ns"]


def capture_warnings(path: pathlib.Path, manifest: dict | None) -> list[dict]:
    """What the manifest says the capture missed."""
    if manifest is None or not manifest.get("all_gpu_activity"):
        warnings = [
            {
                "code": "GPU_ACTIVITY_COVERAGE_UNKNOWN",
                "message": f"no manifest records that {path} captured every kernel, copy, and memset; device idle time may include activity the capture filtered out",
            }
        ]
    else:
        warnings = []
    if manifest is None:
        return warnings
    losses = {
        "dropped_records": manifest.get("dropped_records", 0),
        "unknown_records": manifest.get("unknown_records", 0),
    }
    lost = {name: count for name, count in losses.items() if count}
    if lost or manifest.get("record_limit_reached") is not None or manifest.get("capture_failed"):
        warnings.append(
            {
                "code": "CAPTURE_INCOMPLETE",
                "message": f"{path} lost records ({lost or 'none counted'}), hit its record limit, or failed; budgets and gaps miss that activity",
            }
        )
    return warnings


# Wall-clock offsets of a capture's start and end anchors that differ by more
# than this mean the wall clock was stepped or slewed during the capture.
WALL_CLOCK_DRIFT_NS = 1_000_000


def wall_clock(manifest: dict | None):
    """A function from host-clock nanoseconds to a UTC timestamp, and the
    drift between the capture's start and end anchors; `None` without one."""
    anchors = (manifest or {}).get("wall_clock")
    if not anchors:
        return None, None
    start, end = anchors["start"], anchors["end"]

    def offset(anchor: dict) -> int:
        return anchor["realtime_ns"] - anchor["monotonic_ns"]

    def to_wall(monotonic_ns: int) -> str:
        nearer = min((start, end), key=lambda anchor: abs(monotonic_ns - anchor["monotonic_ns"]))
        realtime = monotonic_ns + offset(nearer)
        seconds, nanoseconds = divmod(realtime, 1_000_000_000)
        moment = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
        return moment.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanoseconds:09d}Z"

    return to_wall, offset(end) - offset(start)


def annotate_wall(node, to_wall, clocks: set) -> None:
    """Add UTC wall times beside host-clock `start_ns`, `end_ns`, and
    `timestamp_ns` fields; raw CUPTI timestamps are left alone. A node
    without its own clock inherits its parent's."""
    if isinstance(node, list):
        for item in node:
            annotate_wall(item, to_wall, clocks)
        return
    if not isinstance(node, dict):
        return
    if node.get("clock_domains"):
        clocks = set(node["clock_domains"])
    elif node.get("clock_domain"):
        clocks = {node["clock_domain"]}
    host = bool(clocks) and clocks <= HOST_CLOCKS
    for field, wall in (("start_ns", "start_wall"), ("end_ns", "end_wall"), ("timestamp_ns", "wall_time")):
        if host and isinstance(node.get(field), int):
            node[wall] = to_wall(node[field])
    for value in list(node.values()):
        annotate_wall(value, to_wall, clocks)


def device_uuids(manifest: dict | None) -> dict:
    if manifest is None:
        return {}
    pid = manifest["target"]["pid"]
    return {(pid, device["device_id"]): device["uuid"] for device in manifest.get("cuda_devices", [])}


def manifest_sm_count(manifest: dict | None) -> int | None:
    """The SM count every device in the manifest reports, when they all
    report limits and share one; otherwise None, so no launch is compared
    against another GPU's count."""
    devices = (manifest or {}).get("cuda_devices", [])
    if not devices or any(not device.get("limits") for device in devices):
        return None
    counts = {device["limits"]["multiprocessor_count"] for device in devices}
    return counts.pop() if len(counts) == 1 else None


def device_limits(manifest: dict | None) -> dict:
    """Each device's cuDeviceGetAttribute limits by (pid, device_id)."""
    if manifest is None:
        return {}
    pid = manifest["target"]["pid"]
    return {
        (pid, device["device_id"]): device["limits"]
        for device in manifest.get("cuda_devices", [])
        if device.get("limits")
    }


def analyze(
    path: pathlib.Path,
    *,
    top_gaps: int = 5,
    comm_kernel: re.Pattern = re.compile(DEFAULT_COMM_KERNEL),
    sm_count: int | None = None,
    tiny_kernel_ns: int = round(DEFAULT_TINY_KERNEL_US * 1_000),
    small_memcpy_bytes: int = DEFAULT_SMALL_MEMCPY_BYTES,
    measurement: pathlib.Path | None = None,
    outliers: int = 10,
    window: tuple[str, object] | None = None,
    window_ns: int = 0,
    max_slice_events: int = 200,
    python_samples: pathlib.Path | None = None,
    cpu_samples: pathlib.Path | None = None,
) -> dict:
    events = load_events(path)
    manifest = load_manifest(path)
    intervals, unmatched_starts, unmatched_ends = pair_activities(events)
    # Activity seen at one boundary only ran to the edge of the capture; it
    # keeps the device busy rather than leaving a false idle gap.
    partial = boundary_intervals(events, intervals, manifest_window(manifest))
    summed = sum(item["duration_ns"] for item in intervals)
    warnings = capture_warnings(path, manifest)
    if unmatched_starts or unmatched_ends:
        warnings.append(
            {
                "code": "UNPAIRED_ACTIVITY_BOUNDARIES",
                "message": "durations exclude unpaired start or end records; device budgets stretch them to the capture edge",
            }
        )
    idle_gaps = device_idle_gaps(intervals + partial, top_gaps)
    outlier_report = measurement_outliers(measurement, outliers) if measurement else None
    window_report = None
    if window is not None:
        kind, value = window
        if kind == "gap":
            if not 1 <= value <= len(idle_gaps):
                raise ValueError(f"--slice-gap {value}: only {len(idle_gaps)} idle gaps")
            target = idle_gaps[value - 1]
        elif kind == "outlier":
            if outlier_report is None:
                raise ValueError("--slice-outlier requires --measurement")
            if not 1 <= value <= len(outlier_report["slowest"]):
                raise ValueError(
                    f"--slice-outlier {value}: only {len(outlier_report['slowest'])} outliers"
                )
            target = outlier_report["slowest"][value - 1]
        else:
            target = {"start_ns": value[0], "end_ns": value[1]}
        start_ns = target["start_ns"] - window_ns
        end_ns = target["end_ns"] + window_ns
        if kind == "gap":
            scope = {"pid": target["pid"], "clocks": comparable_clocks({target["clock_domain"]})}
        elif kind == "outlier":
            scope = {"pid": target["pid"], "clocks": comparable_clocks(set(target["clock_domains"]))}
        else:
            scope = {}
        window_report = {
            "around": {"kind": kind, "start_ns": target["start_ns"], "end_ns": target["end_ns"]},
            "window_ns": window_ns,
            **slice_events(events, start_ns, end_ns, max_slice_events, **scope),
        }
        if python_samples is not None or cpu_samples is not None:
            # Sampled stacks use CLOCK_MONOTONIC; only host-clock slices line
            # up with them. A gap or outlier carries its own clock and
            # process; a time range uses the events inside it, or the whole
            # trace when it holds none.
            evidence = [
                event for event in events if start_ns <= event["timestamp_ns"] <= end_ns
            ] or events
            if kind == "gap":
                domains = {target["clock_domain"]}
                pids = {target["pid"]}
            elif kind == "outlier":
                domains = set(target["clock_domains"])
                pids = {target["pid"]}
            else:
                domains = {event.get("clock_domain") for event in evidence}
                pids = {event.get("pid") for event in evidence}
            aligned = bool(domains) and domains <= HOST_CLOCKS
            for name, label, path_arg in (
                ("python", "Python", python_samples),
                ("cpu", "CPU", cpu_samples),
            ):
                if path_arg is None:
                    continue
                window_report[name] = None
                if not aligned:
                    warnings.append(
                        {
                            "code": f"{name.upper()}_CLOCK_UNALIGNED",
                            "message": f"the slice's timestamps are not all CLOCK_MONOTONIC; {label} samples were not placed in it",
                        }
                    )
                    continue
                if name == "python":
                    samples, other = load_python_samples(path_arg, pids, start_ns, end_ns)
                    window_report[name] = python_slice(samples)
                else:
                    stacks, samples, other = load_cpu_samples(path_arg, pids, start_ns, end_ns)
                    window_report[name] = cpu_slice(stacks, samples)
                if other:
                    warnings.append(
                        {
                            "code": f"{name.upper()}_SAMPLES_OTHER_PROCESS",
                            "message": f"{other} {label} samples in the slice come from processes other than the slice's and were left out",
                        }
                    )
    if outlier_report and outlier_report["source"] == ["rank_exemplars"]:
        warnings.append(
            {
                "code": "OUTLIERS_FROM_EXEMPLARS",
                "message": "measurement has summary evidence; rerun with --evidence full to rank every pair",
            }
        )
    to_wall, drift = wall_clock(manifest)
    if drift is not None and abs(drift) > WALL_CLOCK_DRIFT_NS:
        warnings.append(
            {
                "code": "WALL_CLOCK_DRIFT",
                "message": f"the wall clock moved {drift} ns against CLOCK_MONOTONIC during the capture; wall times carry that error",
            }
        )
    report = {
        "analysis_version": ANALYSIS_VERSION,
        "input": str(path),
        "events": {
            "total": len(events),
            "by_type": dict(
                sorted(collections.Counter(event["event_type"] for event in events).items())
            ),
            "paired_activities": len(intervals),
            "unmatched_activity_starts": unmatched_starts,
            "unmatched_activity_ends": unmatched_ends,
        },
        "capture": {
            "manifest": manifest is not None,
            "all_gpu_activity": bool(manifest and manifest.get("all_gpu_activity")),
            "window": manifest["window"] if manifest else None,
            "wall_clock_drift_ns": drift,
            "communication_kernels": comm_kernel.pattern,
        },
        "devices": device_budgets(intervals + partial, device_uuids(manifest), comm_kernel, top_gaps),
        "gpu": {
            "summed_activity_ns": summed,
            "top_idle_gaps": idle_gaps,
        },
        "kernels": kernel_report(
            intervals,
            tiny_kernel_ns=tiny_kernel_ns,
            sm_count=sm_count if sm_count is not None else manifest_sm_count(manifest),
            sm_count_source="--sm-count" if sm_count is not None else "manifest",
            device_limits=device_limits(manifest),
        ),
        "memcpy": memcpy_report(
            intervals,
            small_memcpy_bytes=small_memcpy_bytes,
        ),
        "graphs": graph_report(intervals),
        "nvtx": nvtx_report(events),
        "memset": {
            "duration": duration_summary(
                [
                    item["duration_ns"]
                    for item in intervals
                    if item["kind"] == "memset"
                ]
            )
        },
        "streams": stream_report(intervals + partial, top_gaps),
        "outliers": outlier_report,
        "slice": window_report,
        "warnings": warnings,
    }
    if to_wall is not None:
        clocks = {event.get("clock_domain") for event in events}
        for section in ("capture", "devices", "gpu", "streams", "outliers", "slice"):
            annotate_wall(report[section], to_wall, clocks)
    return report


def compare(paths: list[pathlib.Path], *, top_gaps: int, comm_kernel: re.Pattern) -> dict:
    """GPU budgets of several artifacts of one host, over the window they
    share. Each artifact is one process, so its events are never paired with
    another's; only their time budgets are compared."""
    inputs = []
    warnings = []
    for path in paths:
        events = load_events(path)
        manifest = load_manifest(path)
        intervals, _, _ = pair_activities(events)
        intervals += boundary_intervals(events, intervals, manifest_window(manifest))
        clocks = {item["clock_domain"] for item in intervals}
        if manifest is None:
            warnings.append(
                {
                    "code": "NO_MANIFEST",
                    "message": f"{path} has no manifest: its window is its activity span and its GPUs have no UUIDs",
                }
            )
        warnings.extend(capture_warnings(path, manifest))
        _, drift = wall_clock(manifest)
        if drift is not None and abs(drift) > WALL_CLOCK_DRIFT_NS:
            warnings.append(
                {
                    "code": "WALL_CLOCK_DRIFT",
                    "message": f"{path}: the wall clock moved {drift} ns against CLOCK_MONOTONIC during the capture; its wall times carry that error",
                }
            )
        if manifest is not None:
            window = (manifest["window"]["start_ns"], manifest["window"]["end_ns"])
        elif intervals:
            window = (
                min(item["start_ns"] for item in intervals),
                max(item["end_ns"] for item in intervals),
            )
        else:
            window = None
        inputs.append((path, intervals, manifest, clocks, window))
    host = all(clocks and clocks <= HOST_CLOCKS for _, _, _, clocks, _ in inputs)
    windows = [window for *_, window in inputs if window is not None]
    common = None
    if host and len(windows) == len(inputs):
        start = max(window[0] for window in windows)
        end = min(window[1] for window in windows)
        common = (start, end) if start < end else None
    if not host:
        warnings.append(
            {
                "code": "CLOCKS_NOT_COMPARABLE",
                "message": "not every artifact is on CLOCK_MONOTONIC; each is budgeted over its own span",
            }
        )
    elif common is None:
        warnings.append(
            {
                "code": "NO_COMMON_WINDOW",
                "message": "the artifacts share no instant; each is budgeted over its own span, so compare shares, not totals",
            }
        )
    rows = []
    for path, intervals, manifest, _, _ in inputs:
        for row in device_budgets(intervals, device_uuids(manifest), comm_kernel, top_gaps, common):
            span = row["span"]["ns"]
            row["input"] = str(path)
            to_wall, _ = wall_clock(manifest)
            if to_wall is not None:
                annotate_wall(row, to_wall, set())
            row["shares"] = {
                name: round(row[f"{name}_ns"] / span, 6) if span else None
                for name in ("busy", "idle", "compute", "communication_only")
            }
            rows.append(row)
    def extreme(key, pick):
        candidates = [row for row in rows if row["shares"][key] is not None]
        if not candidates:
            return None
        row = pick(candidates, key=lambda row: row["shares"][key])
        return {"input": row["input"], "pid": row["pid"], "device_id": row["device_id"],
                "uuid": row["uuid"], "share": row["shares"][key]}
    computes = [row["shares"]["compute"] for row in rows if row["shares"]["compute"] is not None]
    return {
        "analysis_version": ANALYSIS_VERSION,
        "inputs": [str(path) for path in paths],
        "window": {"start_ns": common[0], "end_ns": common[1]} if common else None,
        "communication_kernels": comm_kernel.pattern,
        "devices": rows,
        "spread": {
            "compute_share": round(max(computes) - min(computes), 6) if computes else None,
            # On a collective, the rank that computes longest is the one its
            # peers wait for; the one waiting longest computes least.
            "most_compute": extreme("compute", max),
            "most_communication_only": extreme("communication_only", max),
            "most_idle": extreme("idle", max),
        },
        "warnings": warnings,
    }


def metric_delta(base_value: int | float | None, candidate_value: int | float | None) -> dict:
    if base_value is None or candidate_value is None:
        return {
            "base": base_value,
            "candidate": candidate_value,
            "delta": None,
            "ratio": None,
        }
    delta = candidate_value - base_value
    if isinstance(delta, float):
        delta = round(delta, 6)
    ratio = round(candidate_value / base_value, 6) if base_value else None
    return {
        "base": base_value,
        "candidate": candidate_value,
        "delta": delta,
        "ratio": ratio,
    }


def diff_traces(
    base_path: pathlib.Path,
    candidate_path: pathlib.Path,
    *,
    top_gaps: int,
    comm_kernel: re.Pattern,
    sm_count: int | None,
    tiny_kernel_ns: int,
    small_memcpy_bytes: int,
    top_diff: int,
) -> dict:
    """Compare two separate captures (different batch sizes, configs, or before/after edits)."""
    base = analyze(
        base_path,
        top_gaps=top_gaps,
        comm_kernel=comm_kernel,
        sm_count=sm_count,
        tiny_kernel_ns=tiny_kernel_ns,
        small_memcpy_bytes=small_memcpy_bytes,
    )
    candidate = analyze(
        candidate_path,
        top_gaps=top_gaps,
        comm_kernel=comm_kernel,
        sm_count=sm_count,
        tiny_kernel_ns=tiny_kernel_ns,
        small_memcpy_bytes=small_memcpy_bytes,
    )

    def device_totals(report: dict) -> dict:
        span_ns = sum(row["span"]["ns"] for row in report["devices"])
        busy_ns = sum(row["busy_ns"] for row in report["devices"])
        return {
            "span_ns": span_ns,
            "busy_ns": busy_ns,
            "busy_share": round(busy_ns / span_ns, 6) if span_ns else None,
            "idle_ns": sum(row["idle_ns"] for row in report["devices"]),
            "compute_ns": sum(row["compute_ns"] for row in report["devices"]),
            "communication_ns": sum(row["communication_ns"] for row in report["devices"]),
            "transfer_ns": sum(row["transfer_ns"] for row in report["devices"]),
            "graph_ns": sum(row["graph_ns"] for row in report["devices"]),
        }

    base_dev = device_totals(base)
    cand_dev = device_totals(candidate)

    base_kernels = {item["name"]: item for item in base["kernels"]["by_name"]}
    cand_kernels = {item["name"]: item for item in candidate["kernels"]["by_name"]}
    added_kernels = [
        {
            "name": name,
            "count": item["duration"]["count"],
            "total_ns": item["duration"]["total_ns"],
            "p50_ns": item["duration"]["p50_ns"],
            "time_share": item["summed_kernel_time_share"],
        }
        for name, item in sorted(
            ((name, item) for name, item in cand_kernels.items() if name not in base_kernels),
            key=lambda entry: (-entry[1]["duration"]["total_ns"], entry[0]),
        )[:top_diff]
    ]
    removed_kernels = [
        {
            "name": name,
            "count": item["duration"]["count"],
            "total_ns": item["duration"]["total_ns"],
            "p50_ns": item["duration"]["p50_ns"],
            "time_share": item["summed_kernel_time_share"],
        }
        for name, item in sorted(
            ((name, item) for name, item in base_kernels.items() if name not in cand_kernels),
            key=lambda entry: (-entry[1]["duration"]["total_ns"], entry[0]),
        )[:top_diff]
    ]
    changed_kernels = []
    for name in sorted(set(base_kernels) & set(cand_kernels)):
        b_dur = base_kernels[name]["duration"]
        c_dur = cand_kernels[name]["duration"]
        delta_ns = c_dur["total_ns"] - b_dur["total_ns"]
        changed_kernels.append(
            {
                "name": name,
                "base_count": b_dur["count"],
                "candidate_count": c_dur["count"],
                "base_total_ns": b_dur["total_ns"],
                "candidate_total_ns": c_dur["total_ns"],
                "delta_ns": delta_ns,
                "ratio": round(c_dur["total_ns"] / b_dur["total_ns"], 6) if b_dur["total_ns"] else None,
                "base_p50_ns": b_dur["p50_ns"],
                "candidate_p50_ns": c_dur["p50_ns"],
            }
        )
    changed_kernels.sort(key=lambda item: (-abs(item["delta_ns"]), item["name"]))
    changed_kernels = changed_kernels[:top_diff]

    base_mem = {
        (item["kind"], item["src_memory"], item["dst_memory"]): item
        for item in base["memcpy"]["by_memory"]
    }
    cand_mem = {
        (item["kind"], item["src_memory"], item["dst_memory"]): item
        for item in candidate["memcpy"]["by_memory"]
    }
    mem_diff = []
    for key in sorted(
        set(base_mem) | set(cand_mem),
        key=lambda item: (item[0], item[1] or "", item[2] or ""),
    ):
        b_item = base_mem.get(key)
        c_item = cand_mem.get(key)
        b_ns = b_item["duration"]["total_ns"] if b_item else 0
        c_ns = c_item["duration"]["total_ns"] if c_item else 0
        b_bytes = b_item["total_bytes"] if b_item else 0
        c_bytes = c_item["total_bytes"] if c_item else 0
        mem_diff.append(
            {
                "kind": key[0],
                "src_memory": key[1],
                "dst_memory": key[2],
                "base_count": b_item["duration"]["count"] if b_item else 0,
                "candidate_count": c_item["duration"]["count"] if c_item else 0,
                "base_total_bytes": b_bytes,
                "candidate_total_bytes": c_bytes,
                "delta_bytes": c_bytes - b_bytes,
                "base_total_ns": b_ns,
                "candidate_total_ns": c_ns,
                "delta_ns": c_ns - b_ns,
            }
        )
    mem_diff.sort(key=lambda item: (-abs(item["delta_ns"]), item["kind"]))

    base_nvtx = {
        (item["domain"], item["name"], item["range_kind"]): item
        for item in base["nvtx"]["by_name"]
    }
    cand_nvtx = {
        (item["domain"], item["name"], item["range_kind"]): item
        for item in candidate["nvtx"]["by_name"]
    }
    nvtx_added = [
        {
            "domain": key[0],
            "name": key[1],
            "range_kind": key[2],
            "count": item["duration"]["count"],
            "total_ns": item["duration"]["total_ns"],
            "p50_ns": item["duration"]["p50_ns"],
        }
        for key, item in sorted(
            ((k, v) for k, v in cand_nvtx.items() if k not in base_nvtx),
            key=lambda entry: (-entry[1]["duration"]["total_ns"], entry[0][0] or "", entry[0][1]),
        )[:top_diff]
    ]
    nvtx_removed = [
        {
            "domain": key[0],
            "name": key[1],
            "range_kind": key[2],
            "count": item["duration"]["count"],
            "total_ns": item["duration"]["total_ns"],
            "p50_ns": item["duration"]["p50_ns"],
        }
        for key, item in sorted(
            ((k, v) for k, v in base_nvtx.items() if k not in cand_nvtx),
            key=lambda entry: (-entry[1]["duration"]["total_ns"], entry[0][0] or "", entry[0][1]),
        )[:top_diff]
    ]
    nvtx_changed = []
    for key in sorted(
        set(base_nvtx) & set(cand_nvtx),
        key=lambda item: (item[0] or "", item[1], item[2] or ""),
    ):
        b_dur = base_nvtx[key]["duration"]
        c_dur = cand_nvtx[key]["duration"]
        delta_ns = c_dur["total_ns"] - b_dur["total_ns"]
        nvtx_changed.append(
            {
                "domain": key[0],
                "name": key[1],
                "range_kind": key[2],
                "base_count": b_dur["count"],
                "candidate_count": c_dur["count"],
                "base_total_ns": b_dur["total_ns"],
                "candidate_total_ns": c_dur["total_ns"],
                "delta_ns": delta_ns,
                "ratio": round(c_dur["total_ns"] / b_dur["total_ns"], 6) if b_dur["total_ns"] else None,
                "base_p50_ns": b_dur["p50_ns"],
                "candidate_p50_ns": c_dur["p50_ns"],
            }
        )
    nvtx_changed.sort(key=lambda item: (-abs(item["delta_ns"]), item["name"]))
    nvtx_changed = nvtx_changed[:top_diff]

    return {
        "analysis_version": ANALYSIS_VERSION,
        "base": str(base_path),
        "candidate": str(candidate_path),
        "summary": {
            "span_ns": metric_delta(base_dev["span_ns"], cand_dev["span_ns"]),
            "busy_ns": metric_delta(base_dev["busy_ns"], cand_dev["busy_ns"]),
            "busy_share": metric_delta(base_dev["busy_share"], cand_dev["busy_share"]),
            "idle_ns": metric_delta(base_dev["idle_ns"], cand_dev["idle_ns"]),
            "compute_ns": metric_delta(base_dev["compute_ns"], cand_dev["compute_ns"]),
            "communication_ns": metric_delta(base_dev["communication_ns"], cand_dev["communication_ns"]),
            "transfer_ns": metric_delta(base_dev["transfer_ns"], cand_dev["transfer_ns"]),
            "graph_ns": metric_delta(base_dev["graph_ns"], cand_dev["graph_ns"]),
            "kernel_total_ns": metric_delta(
                base["kernels"]["duration"]["total_ns"],
                candidate["kernels"]["duration"]["total_ns"],
            ),
            "kernel_count": metric_delta(
                base["kernels"]["duration"]["count"],
                candidate["kernels"]["duration"]["count"],
            ),
            "overlap_factor": metric_delta(
                base["kernels"]["overlap_factor"],
                candidate["kernels"]["overlap_factor"],
            ),
            "short_kernel_time_share": metric_delta(
                base["kernels"]["short_kernels"]["time_share"],
                candidate["kernels"]["short_kernels"]["time_share"],
            ),
            # Each trace's share is against its own SM count, from
            # --sm-count or its manifest.
            "under_sm_grid_time_share": metric_delta(
                base["kernels"]["under_sm_grid"]["time_share"],
                candidate["kernels"]["under_sm_grid"]["time_share"],
            )
            if base["kernels"]["under_sm_grid"] and candidate["kernels"]["under_sm_grid"]
            else None,
            "memcpy_total_ns": metric_delta(
                base["memcpy"]["duration"]["total_ns"],
                candidate["memcpy"]["duration"]["total_ns"],
            ),
            "memcpy_total_bytes": metric_delta(
                base["memcpy"]["total_bytes"],
                candidate["memcpy"]["total_bytes"],
            ),
            "memcpy_bandwidth_gbps": metric_delta(
                base["memcpy"]["bandwidth_gbps"],
                candidate["memcpy"]["bandwidth_gbps"],
            ),
            "small_memcpy_count": metric_delta(
                base["memcpy"]["small_copies"]["count"],
                candidate["memcpy"]["small_copies"]["count"],
            ),
            "graph_total_ns": metric_delta(
                base["graphs"]["duration"]["total_ns"],
                candidate["graphs"]["duration"]["total_ns"],
            ),
            "nvtx_total_ns": metric_delta(
                base["nvtx"]["duration"]["total_ns"],
                candidate["nvtx"]["duration"]["total_ns"],
            ),
        },
        "kernels": {
            "added": added_kernels,
            "removed": removed_kernels,
            "changed": changed_kernels,
        },
        "memcpy": {
            "by_memory": mem_diff,
        },
        "nvtx": {
            "added": nvtx_added,
            "removed": nvtx_removed,
            "changed": nvtx_changed,
        },
        "warnings": {
            "base": base["warnings"],
            "candidate": candidate["warnings"],
        },
    }


def parse_around(value: str) -> tuple[int, int]:
    start, _, end = value.partition(":")
    start_ns = int(start)
    end_ns = int(end) if end else start_ns
    if end_ns < start_ns:
        raise argparse.ArgumentTypeError("--around END_NS must not precede START_NS")
    return (start_ns, end_ns)


def positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def non_negative_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def non_negative_float(value: str) -> float:
    number = float(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Summarize kernels, launch geometry, copies, NVTX ranges, overlap, "
        "streams, gaps, outliers, time slices, and two-trace diffs in xprobe Event JSONL"
    )
    parser.add_argument("trace", type=pathlib.Path, nargs="+",
                        help="Event JSONL artifacts; pass two with --diff to diff separate captures, "
                        "or several without --diff to compare concurrent ranks on one host")
    parser.add_argument("--diff", action="store_true",
                        help="diff two separate captures (base then candidate): added/removed/changed kernels, copies, and NVTX")
    parser.add_argument("--top-diff", type=positive, default=20,
                        help="maximum entries per diff bucket under --diff (default: 20)")
    parser.add_argument("--comm-kernel", default=DEFAULT_COMM_KERNEL, metavar="REGEX",
                        help="kernel names counted as communication (default: nccl, which also matches mangled names)")
    parser.add_argument("--sm-count", type=positive, default=None, metavar="N",
                        help="GPU SM count for kernels.under_sm_grid (grid_blocks < N); defaults to the SM count the capture manifest reports when every device shares one")
    parser.add_argument("--tiny-kernel-us", type=non_negative_float, default=DEFAULT_TINY_KERNEL_US, metavar="US",
                        help="duration threshold in microseconds for kernels.short_kernels (default: 10.0)")
    parser.add_argument("--small-memcpy-bytes", type=non_negative_int, default=DEFAULT_SMALL_MEMCPY_BYTES, metavar="BYTES",
                        help="byte threshold for memcpy.small_copies (default: 1024)")
    parser.add_argument("--top-gaps", type=positive, default=5,
                        help="idle gaps to rank per device and per stream")
    parser.add_argument("--measurement", type=pathlib.Path,
                        help="measure result JSON whose slowest pairs to rank")
    parser.add_argument("--outliers", type=positive, default=10,
                        help="slowest pairs to list from --measurement")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--slice-gap", type=positive, metavar="RANK",
                        help="list events around the RANK-th largest device idle gap")
    target.add_argument("--slice-outlier", type=positive, metavar="RANK",
                        help="list events around the RANK-th slowest measured pair")
    target.add_argument("--around", type=parse_around, metavar="START_NS[:END_NS]",
                        help="list events around explicit timestamps")
    parser.add_argument("--window-ms", type=float, default=0.0,
                        help="padding before and after the slice target")
    parser.add_argument("--max-slice-events", type=positive, default=200)
    parser.add_argument("--python-samples", type=pathlib.Path,
                        help="measure --python-sample artifact whose stacks to add to the slice")
    parser.add_argument("--cpu-samples", type=pathlib.Path,
                        help="measure --cpu-sample artifact whose on-CPU stacks to add to the slice")
    args = parser.parse_args()
    try:
        comm_kernel = re.compile(args.comm_kernel)
    except re.error as error:
        parser.error(f"--comm-kernel is not a regular expression: {error}")
    tiny_kernel_ns = round(args.tiny_kernel_us * 1_000)
    if args.diff:
        if len(args.trace) != 2:
            parser.error("--diff requires exactly two traces: BASE CANDIDATE")
        if (
            args.measurement or args.slice_gap or args.slice_outlier or args.around
            or args.python_samples or args.cpu_samples
        ):
            parser.error("--diff cannot be combined with --measurement, slices, --python-samples, or --cpu-samples")
        report = diff_traces(
            args.trace[0],
            args.trace[1],
            top_gaps=args.top_gaps,
            comm_kernel=comm_kernel,
            sm_count=args.sm_count,
            tiny_kernel_ns=tiny_kernel_ns,
            small_memcpy_bytes=args.small_memcpy_bytes,
            top_diff=args.top_diff,
        )
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return
    if len(args.trace) > 1:
        if (
            args.measurement or args.slice_gap or args.slice_outlier or args.around
            or args.python_samples or args.cpu_samples
        ):
            parser.error("--measurement, slices, --python-samples, and --cpu-samples take one trace")
        report = compare(args.trace, top_gaps=args.top_gaps, comm_kernel=comm_kernel)
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return
    for flag, value in (("--python-samples", args.python_samples), ("--cpu-samples", args.cpu_samples)):
        if value is not None and not (args.slice_gap or args.slice_outlier or args.around):
            parser.error(f"{flag} requires --slice-gap, --slice-outlier, or --around")
    if args.window_ms < 0:
        parser.error("--window-ms must not be negative")
    window = None
    if args.slice_gap is not None:
        window = ("gap", args.slice_gap)
    elif args.slice_outlier is not None:
        window = ("outlier", args.slice_outlier)
    elif args.around is not None:
        window = ("timestamps", args.around)
    report = analyze(
        args.trace[0],
        top_gaps=args.top_gaps,
        comm_kernel=comm_kernel,
        sm_count=args.sm_count,
        tiny_kernel_ns=tiny_kernel_ns,
        small_memcpy_bytes=args.small_memcpy_bytes,
        measurement=args.measurement,
        outliers=args.outliers,
        window=window,
        window_ns=round(args.window_ms * 1_000_000),
        max_slice_events=args.max_slice_events,
        python_samples=args.python_samples,
        cpu_samples=args.cpu_samples,
    )
    json.dump(report, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
