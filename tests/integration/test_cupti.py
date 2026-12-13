#!/usr/bin/env python3
import collections
import json
import pathlib
import struct
import subprocess
import sys
import tempfile


HEADER = struct.Struct("<8s6I7Q")
RECORD = struct.Struct("<Q16I128s")
EXPECTED_ACTIVITY_COUNTS = {3: 3, 4: 3, 5: 3, 6: 3, 7: 1, 8: 1}
EXPECTED_EVENT_TYPES = {
    "cuda_api_entry",
    "cuda_api_exit",
    "gpu_kernel_start",
    "gpu_kernel_end",
    "gpu_memcpy_start",
    "gpu_memcpy_end",
    "gpu_memset_start",
    "gpu_memset_end",
}


def decode_record(raw: bytes) -> dict[str, int | str]:
    fields = RECORD.unpack(raw)
    return {
        "timestamp_ns": fields[0],
        "kind": fields[1],
        "pid": fields[2],
        "tid": fields[3],
        "device_id": fields[4],
        "context_id": fields[5],
        "stream_id": fields[6],
        "correlation_id": fields[7],
        "callback_domain": fields[8],
        "callback_id": fields[9],
        "bytes": fields[10] | (fields[11] << 32),
        "copy_kind": fields[12],
        "memset_value": fields[13],
        "src_memory_kind": fields[13],
        "dst_memory_kind": fields[14],
        "runtime_correlation_id": fields[16],
        "name": fields[17].split(b"\0", 1)[0].decode("utf-8"),
    }


def read_capture(path: pathlib.Path) -> tuple[dict[str, int], list[dict[str, int | str]]]:
    data = path.read_bytes()
    if len(data) < HEADER.size:
        raise AssertionError("CUPTI capture is shorter than its header")
    fields = HEADER.unpack_from(data)
    if fields[1] != 4:
        raise AssertionError(f"expected capture ABI 4, found {fields[1]}")
    header = {
        "abi_version": fields[1],
        "header_size": fields[2],
        "record_size": fields[3],
        "feature_flags": fields[4],
        "capture_state": fields[5],
        "stop_reason": fields[6],
        "record_count": fields[7],
        "record_capacity": fields[8],
        "observed_records": fields[9],
        "agent_dropped_records": fields[10],
        "cupti_dropped_records": fields[11],
        "unknown_records": fields[12],
        "record_offset": fields[13],
    }
    assert fields[0] == b"XPCUPTI\0"
    assert header["abi_version"] == 4
    assert header["header_size"] == HEADER.size
    assert header["record_size"] == RECORD.size
    # Transfer records (2), memory kinds (16), the device table (128), the
    # clock table (4096), and kernel resources (8192) are always present;
    # host-monotonic time (1) and peer copies (32) depend on the capture.
    assert header["feature_flags"] & ~(1 | 32) == 2 | 16 | 128 | 4096 | 8192, header
    count, entry_size = struct.unpack_from("<2I", data, HEADER.size)
    assert entry_size == 96 and 0 < count <= 64, (count, entry_size)
    entries = [HEADER.size + 8 + index * entry_size for index in range(count)]
    header["device_uuids"] = [data[entry + 8 : entry + 24].hex() for entry in entries]
    # Every device reports its limits (flag 2).
    assert all(struct.unpack_from("<I", data, entry + 4)[0] & 2 for entry in entries)
    start = HEADER.size + 8 + count * entry_size
    # The clock table: records left out before ARM and after STOP.
    before_arm, after_stop = struct.unpack_from("<QQ", data, start)
    header["records_before_arm"] = before_arm
    header["records_after_stop"] = after_stop
    start += 16
    assert len(data) == start + header["record_count"] * RECORD.size
    records = [
        decode_record(data[offset : offset + RECORD.size])
        for offset in range(start, len(data), RECORD.size)
    ]
    return header, records


def measure(
    xprobe: pathlib.Path,
    capture: pathlib.Path,
    start_selector: str,
    end_selector: str,
    samples: str,
    policy: str = "exact",
) -> dict:
    completed = subprocess.run(
        [
            xprobe,
            "measure",
            "--input",
            capture,
            "--from",
            start_selector,
            "--to",
            end_selector,
            "--match",
            policy,
            "--samples",
            samples,
            "--json",
            "--non-interactive",
            "--no-color",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        sys.stdout.write(completed.stdout)
        sys.stderr.write(completed.stderr)
        raise SystemExit(completed.returncode)
    assert completed.stderr == ""
    return json.loads(completed.stdout)


def check_occupancy(workspace: pathlib.Path, xprobe: pathlib.Path, output_dir: str) -> None:
    """Each kernel's resources and the device limits give the blocks per SM
    that the CUDA occupancy API reports for the same launch."""
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(workspace / "skills/xprobe-perf-profiling/scripts"))
    import analyze_trace

    capture = pathlib.Path(output_dir) / "occupancy.bin"
    truth = {
        item["name"]: item
        for item in map(json.loads, (pathlib.Path(output_dir) / "occupancy-truth.jsonl").read_text().splitlines())
    }
    measured = subprocess.run(
        [
            xprobe, "measure", "--input", capture,
            "--from", "cuda:kernel_start:name~^_Z.*xprobe_occ_",
            "--to", "cuda:kernel_end:name~^_Z.*xprobe_occ_",
            "--match", "exact", "--json", "--non-interactive", "--no-color",
        ],
        check=True, capture_output=True, text=True,
    )
    limits = json.loads(measured.stdout)["collection"]["cuda_devices"][0]["limits"]
    decoded = subprocess.run(
        [
            xprobe, "dev", "cupti", "--input", capture, "--session-id", "xp_occupancy",
            "--json", "--non-interactive", "--no-color",
        ],
        check=True, capture_output=True, text=True,
    )
    checked = set()
    for event in map(json.loads, decoded.stdout.splitlines()):
        cuda = event.get("cuda") or {}
        if event["event_type"] != "gpu_kernel_start" or "xprobe_occ_" not in (cuda.get("kernel_name") or ""):
            continue
        name = next(name for name in truth if name in cuda["kernel_name"])
        resources = cuda["kernel_resources"]
        # CUPTI reports the allocated register count, which the compiled
        # count rounds up to.
        assert resources["registers_per_thread"] >= truth[name]["registers"], (name, resources)
        expected_dynamic = 90 * 1024 if name == "xprobe_occ_shared" else 0
        assert resources["dynamic_shared_memory_bytes"] == expected_dynamic, (name, resources)
        block = (cuda["block"]["x"], cuda["block"]["y"], cuda["block"]["z"])
        estimate, reason = analyze_trace.theoretical_occupancy(block, resources, limits)
        assert reason is None, reason
        assert estimate["blocks_per_sm"] == truth[name]["blocks_per_sm"], (name, estimate, truth[name])
        checked.add(name)
    assert checked == set(truth), (checked, truth)


def main() -> None:
    if len(sys.argv) not in (3, 4):
        raise SystemExit(
            "usage: test_cupti.py <container-image> <xprobe-binary> [prebuilt-agent]"
        )

    workspace = pathlib.Path(__file__).resolve().parents[2]
    xprobe = workspace / sys.argv[2]
    expect_aligned = ":12.0." not in sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="xprobe-cupti-") as output_dir:
        capture = pathlib.Path(output_dir) / "events.bin"
        command = [
            "docker",
            "run",
            "--rm",
            "--gpus",
            "all",
            "--volume",
            f"{workspace}:/workspace:ro",
            "--volume",
            f"{output_dir}:/output",
        ]
        if len(sys.argv) == 4:
            agent = (workspace / sys.argv[3]).resolve()
            command.extend(
                [
                    "--volume",
                    f"{agent}:/prebuilt/libxprobe-cupti.so:ro",
                    "--env",
                    "XPROBE_PREBUILT_AGENT=/prebuilt/libxprobe-cupti.so",
                ]
            )
        command.extend(
            [
                "--workdir",
                "/workspace",
                sys.argv[1],
                "/workspace/tests/integration/run-cupti-live.sh",
                "/output/events.bin",
            ]
        )
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            sys.stdout.write(completed.stdout)
            sys.stderr.write(completed.stderr)
            raise SystemExit(completed.returncode)
        header, records = read_capture(capture)
        check_occupancy(workspace, xprobe, output_dir)
        decoded = subprocess.run(
            [
                xprobe,
                "dev",
                "cupti",
                "--input",
                capture,
                "--session-id",
                "xp_cupti_live",
                "--json",
                "--non-interactive",
                "--no-color",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if decoded.returncode != 0:
            sys.stdout.write(decoded.stdout)
            sys.stderr.write(decoded.stderr)
            raise SystemExit(decoded.returncode)
        assert decoded.stderr == ""
        events = [json.loads(line) for line in decoded.stdout.splitlines()]
        measured = subprocess.run(
            [
                xprobe,
                "measure",
                "--input",
                capture,
                "--from",
                "cuda:kernel_start:name~xprobe_test_kernel.*",
                "--to",
                "cuda:kernel_end:name~xprobe_test_kernel.*",
                "--match",
                "exact",
                "--samples",
                "3",
                "--json",
                "--non-interactive",
                "--no-color",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if measured.returncode != 0:
            sys.stdout.write(measured.stdout)
            sys.stderr.write(measured.stderr)
            raise SystemExit(measured.returncode)
        assert measured.stderr == ""
        measurement = json.loads(measured.stdout)
        # The Agent names each CUDA ordinal's GPU as nvidia-smi does.
        visible = (pathlib.Path(output_dir) / "gpu-uuids.txt").read_text().split()
        devices = measurement["collection"]["cuda_devices"]
        assert [device["uuid"] for device in devices] == visible, (devices, visible)
        assert [device["device_id"] for device in devices] == list(range(len(visible)))
        assert all(device["uuid"].replace("GPU-", "").replace("-", "") in header["device_uuids"]
                   for device in devices)
        # The limits a theoretical occupancy needs come with each device.
        assert all(
            device["limits"]["compute_capability_major"] >= 7
            and device["limits"]["multiprocessor_count"] > 0
            and device["limits"]["warp_size"] == 32
            and device["limits"]["max_registers_per_multiprocessor"] > 0
            for device in devices
        ), devices
        cross_domain = subprocess.run(
            [
                xprobe,
                "measure",
                "--input",
                capture,
                "--from",
                "cuda:runtime_api:cudaLaunchKernel:entry",
                "--to",
                "cuda:kernel_start:name~xprobe_test_kernel.*",
                "--match",
                "exact",
                "--samples",
                "3",
                "--json",
                "--non-interactive",
                "--no-color",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert cross_domain.stderr == ""
        cross_measurement = json.loads(cross_domain.stdout)
        if expect_aligned:
            assert cross_domain.returncode == 0
            driver_measurement = measure(
                xprobe,
                capture,
                "cuda:driver_api:cuLaunchKernel:entry",
                "cuda:kernel_start:name~xprobe_test_kernel.*",
                "3",
            )
            # A copy or memset carries the correlation ID of the API call
            # that issued it.
            api_to_copy = measure(
                xprobe,
                capture,
                "cuda:runtime_api:cudaMemcpy:entry",
                "cuda:memcpy_start:kind=HtoD",
                "2",
            )
            api_to_memset = measure(
                xprobe,
                capture,
                "cuda:runtime_api:cudaMemset:entry",
                "cuda:memset_end",
                "1",
            )
        else:
            assert cross_domain.returncode != 0
            assert cross_measurement["error"]["code"] == "CLOCK_ALIGNMENT_FAILED"
            driver_measurement = None
            api_to_copy = api_to_memset = None
        memcpy_measurement = measure(
            xprobe,
            capture,
            "cuda:memcpy_start:kind=HtoD",
            "cuda:memcpy_end:kind=HtoD",
            "2",
        )
        memset_measurement = measure(
            xprobe,
            capture,
            "cuda:memset_start",
            "cuda:memset_end",
            "1",
        )
        # memset, HtoD, HtoD, then kernels on one stream: only the second
        # copy is followed by a kernel.
        copy_to_kernel = measure(
            xprobe,
            capture,
            "cuda:memcpy_end:kind=HtoD",
            "cuda:kernel_start:name~xprobe_test_kernel.*",
            "2",
            "stream-order",
        )

    counts = collections.Counter(record["kind"] for record in records)
    diagnostics = {"header": header, "counts": counts, "records": records}
    assert counts[1] == counts[2] and counts[1] > 3, diagnostics
    assert {kind: counts[kind] for kind in EXPECTED_ACTIVITY_COUNTS} == (
        EXPECTED_ACTIVITY_COUNTS
    ), diagnostics
    assert header["capture_state"] == 3
    assert header["stop_reason"] == 1
    assert header["record_count"] <= header["record_capacity"]
    assert header["observed_records"] >= header["record_count"]
    assert header["agent_dropped_records"] == 0
    assert header["cupti_dropped_records"] == 0
    assert header["unknown_records"] == 0
    assert header["record_offset"] == 0
    assert bool(header["feature_flags"] & 1) is expect_aligned
    # Copies were requested, so peer copies (CUPTI MEMCPY2) are covered too.
    assert header["feature_flags"] & 32, header
    assert all(record["timestamp_ns"] > 0 for record in records)
    assert all(record["pid"] > 0 and record["tid"] > 0 for record in records)

    runtime_launch_correlations = {
        record["correlation_id"]
        for record in records
        if record["kind"] in {1, 2}
        and record["callback_domain"] == 2
        and "cudaLaunchKernel" in record["name"]
    }
    kernel_correlations = {
        record["correlation_id"] for record in records if record["kind"] in {3, 4}
    }
    assert runtime_launch_correlations == kernel_correlations
    assert all(
        record["runtime_correlation_id"] > 0
        for record in records
        if record["kind"] in {1, 2}
    )
    assert all(
        record["correlation_id"] > 0
        for record in records
        if record["kind"] in {5, 6, 7, 8}
    )
    assert {record["callback_domain"] for record in records if record["kind"] in {1, 2}} == {
        1,
        2,
    }
    assert any(
        "cuLaunchKernel" in record["name"]
        for record in records
        if record["kind"] in {1, 2} and record["callback_domain"] == 1
    )
    assert all(
        "xprobe_test_kernel" in record["name"]
        for record in records
        if record["kind"] in {3, 4}
    )
    # Each kernel record carries its resources (bit 2): registers in the top
    # byte of callback_id, and no shared or local memory for this kernel.
    assert all(
        record["callback_domain"] & 2
        and record["callback_id"] >> 24 > 0
        and record["callback_id"] & 0xFFFFFF == 0
        and record["callback_domain"] >> 16 == 0
        and record["runtime_correlation_id"] == 0
        for record in records
        if record["kind"] in {3, 4}
    ), [record for record in records if record["kind"] in {3, 4}]
    transfer_records = [
        record for record in records if record["kind"] in {5, 6, 7, 8}
    ]
    assert all(record["bytes"] == 4 * (1 << 20) for record in transfer_records)
    assert collections.Counter(
        record["copy_kind"] for record in records if record["kind"] in {5, 6}
    ) == {1: 4, 2: 2}
    assert all(
        record["memset_value"] == 0
        for record in records
        if record["kind"] in {7, 8}
    )
    # The fixture copies between pageable std::vector buffers and the device.
    assert collections.Counter(
        (record["copy_kind"], record["src_memory_kind"], record["dst_memory_kind"])
        for record in records
        if record["kind"] in {5, 6}
    ) == {(1, 1, 3): 4, (2, 3, 1): 2}

    assert len(events) == len(records)
    copies = [event for event in events if event["event_type"].startswith("gpu_memcpy")]
    assert copies and all(
        {event["attributes"]["src_memory"], event["attributes"]["dst_memory"]}
        == {"pageable", "device"}
        for event in copies
    )
    assert {event["event_type"] for event in events} == EXPECTED_EVENT_TYPES
    assert all(event["session_id"] == "xp_cupti_live" for event in events)
    assert [event["sequence"] for event in events] == list(range(len(events)))
    assert [event["timestamp_ns"] for event in events] == sorted(
        event["timestamp_ns"] for event in events
    )
    event_runtime_launch_correlations = {
        event["cuda"]["correlation_id"]
        for event in events
        if event["event_type"] in {"cuda_api_entry", "cuda_api_exit"}
        and event["attributes"]["cuda_api_domain"] == "runtime_api"
        and "cudaLaunchKernel" in event["attributes"]["cuda_api_name"]
    }
    event_kernel_correlations = {
        event["cuda"]["correlation_id"]
        for event in events
        if event["event_type"] in {"gpu_kernel_start", "gpu_kernel_end"}
    }
    assert event_runtime_launch_correlations == event_kernel_correlations
    assert {
        event["attributes"]["cuda_api_domain"]
        for event in events
        if event["event_type"] in {"cuda_api_entry", "cuda_api_exit"}
    } == {"runtime_api", "driver_api"}
    assert all(
        event["clock_domain"] == "host_monotonic"
        for event in events
        if event["event_type"] in {"cuda_api_entry", "cuda_api_exit"}
    )
    expected_activity_clock = (
        "cupti_normalized_to_host_monotonic" if expect_aligned else "cupti"
    )
    assert all(
        event["clock_domain"] == expected_activity_clock
        and event["timestamp_error_ns"] is None
        and event["timestamp_raw"] == event["timestamp_ns"]
        for event in events
        if event["event_type"]
        in {
            "gpu_kernel_start",
            "gpu_kernel_end",
            "gpu_memcpy_start",
            "gpu_memcpy_end",
            "gpu_memset_start",
            "gpu_memset_end",
        }
    )
    assert all(
        "xprobe_test_kernel" in event["cuda"]["kernel_name"]
        for event in events
        if event["event_type"] in {"gpu_kernel_start", "gpu_kernel_end"}
    )
    kernel_resources = [
        event["cuda"].get("kernel_resources")
        for event in events
        if event["event_type"] in {"gpu_kernel_start", "gpu_kernel_end"}
    ]
    assert kernel_resources and all(
        resources is not None
        and resources["registers_per_thread"] > 0
        and resources["static_shared_memory_bytes"] == 0
        and resources["dynamic_shared_memory_bytes"] == 0
        and resources["local_memory_per_thread_bytes"] == 0
        for resources in kernel_resources
    ), kernel_resources
    transfer_events = [
        event
        for event in events
        if event["event_type"]
        in {
            "gpu_memcpy_start",
            "gpu_memcpy_end",
            "gpu_memset_start",
            "gpu_memset_end",
        }
    ]
    assert all(event["cuda"]["bytes"] == 4 * (1 << 20) for event in transfer_events)
    assert all(event["cuda"]["kernel_name"] is None for event in transfer_events)
    assert {
        event["cuda"]["memcpy_kind"]
        for event in events
        if event["event_type"] in {"gpu_memcpy_start", "gpu_memcpy_end"}
    } == {"HtoD", "DtoH"}
    assert all(
        event["attributes"]["memset_value"] == 0
        for event in events
        if event["event_type"] in {"gpu_memset_start", "gpu_memset_end"}
    )
    assert measurement["measurement"]["samples"]["matched"] == 3
    assert measurement["measurement"]["latency_ns"]["min"] > 0
    assert (
        measurement["measurement"]["latency_ns"]["max"]
        >= measurement["measurement"]["latency_ns"]["min"]
    )
    assert measurement["correlation"]["confidence"] == "exact"
    expected_measurement_clock = (
        "cupti_normalized_to_host_monotonic"
        if expect_aligned
        else "cupti_same_domain"
    )
    assert measurement["clock"]["alignment"] == expected_measurement_clock
    assert measurement["clock"]["estimated_error_ns"] == (
        None if expect_aligned else 0
    )
    if expect_aligned:
        assert cross_measurement["measurement"]["samples"]["matched"] == 3
        assert cross_measurement["measurement"]["latency_ns"]["min"] > 0
        assert cross_measurement["correlation"]["confidence"] == "exact"
        assert (
            cross_measurement["clock"]["alignment"]
            == "cupti_normalized_to_host_monotonic"
        )
        assert cross_measurement["clock"]["estimated_error_ns"] is None
        assert [warning["code"] for warning in cross_measurement["warnings"]] == [
            "CLOCK_ERROR_UNAVAILABLE"
        ]
        assert driver_measurement is not None
        assert driver_measurement["measurement"]["samples"]["matched"] == 3
        assert driver_measurement["measurement"]["latency_ns"]["min"] > 0
        assert driver_measurement["correlation"]["confidence"] == "exact"
    assert memcpy_measurement["measurement"]["samples"]["matched"] == 2
    assert copy_to_kernel["measurement"]["samples"]["matched"] == 1, copy_to_kernel
    assert copy_to_kernel["measurement"]["samples"]["unmatched_start"] == 1, copy_to_kernel
    assert memcpy_measurement["measurement"]["latency_ns"]["min"] > 0
    assert memcpy_measurement["correlation"]["confidence"] == "exact"
    assert memset_measurement["measurement"]["samples"]["matched"] == 1
    assert memset_measurement["measurement"]["latency_ns"]["min"] > 0
    assert memset_measurement["correlation"]["confidence"] == "exact"
    for api_to_activity, expected in ((api_to_copy, 2), (api_to_memset, 1)):
        if api_to_activity is None:
            continue
        assert api_to_activity["measurement"]["samples"]["matched"] == expected, api_to_activity
        assert api_to_activity["correlation"]["confidence"] == "exact"
        assert api_to_activity["measurement"]["latency_ns"]["min"] > 0

    print(
        json.dumps(
            {
                "records": len(records),
                "events": len(events),
                "matched": measurement["measurement"]["samples"]["matched"],
                "clock_aligned": expect_aligned,
                "cross_domain_matched": (
                    cross_measurement["measurement"]["samples"]["matched"]
                    if expect_aligned
                    else 0
                ),
                "api_to_kernel_min_ns": (
                    cross_measurement["measurement"]["latency_ns"]["min"]
                    if expect_aligned
                    else None
                ),
                "driver_to_kernel_matched": (
                    driver_measurement["measurement"]["samples"]["matched"]
                    if driver_measurement is not None
                    else 0
                ),
                "memcpy_matched": memcpy_measurement["measurement"]["samples"][
                    "matched"
                ],
                "memset_matched": memset_measurement["measurement"]["samples"][
                    "matched"
                ],
                "kinds": counts,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
