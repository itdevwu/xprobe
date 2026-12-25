//! Inject a real CUPTI Agent into a process that does not use CUDA. Nothing
//! here needs a GPU: a socketed Agent start only opens its control socket,
//! and libcupti does not link libcuda. Without a driver, ARM fails cleanly.
//!
//! ```text
//! XPROBE_TEST_AGENT=build/agent/libxprobe-cupti.so \
//! XPROBE_TEST_CUPTI_DIR=dir/with/libcupti.so.N \
//!   cargo test -p xprobe-cli --test inject_agent -- --ignored --nocapture
//! ```

use std::{
    env, fs,
    path::PathBuf,
    process::{Child, Command},
    thread,
    time::Duration,
};

use xprobe_collector::cupti::{
    self, CuptiArmConfig, CuptiCaptureMode, CuptiCaptureState, CuptiStopReason,
};
use xprobe_core::{inject, inspect};

const TIMEOUT: Duration = Duration::from_secs(10);

fn target(cupti_dir: &str) -> Child {
    let child = Command::new("python3")
        .args(["-c", "import time; time.sleep(120)"])
        .env("LD_LIBRARY_PATH", cupti_dir)
        .spawn()
        .expect("python3 must start");
    thread::sleep(Duration::from_millis(300));
    child
}

#[test]
#[ignore = "needs XPROBE_TEST_AGENT and XPROBE_TEST_CUPTI_DIR; see the module docs"]
fn injects_the_agent_without_a_gpu() {
    let agent = PathBuf::from(env::var("XPROBE_TEST_AGENT").expect("XPROBE_TEST_AGENT"));
    let cupti_dir = env::var("XPROBE_TEST_CUPTI_DIR").expect("XPROBE_TEST_CUPTI_DIR");
    let mut child = target(&cupti_dir);
    let socket = env::temp_dir().join(format!("xprobe-inject-agent-{}.sock", child.id()));

    let report = inspect::run(child.id()).expect("inspect the target");
    let result = inject::activate(
        &report,
        inject::AgentKind::Cupti,
        &agent,
        &socket,
        1024,
        TIMEOUT,
    )
    .expect("inject");
    assert!(result.injected, "{result:?}");
    let maps = fs::read_to_string(format!("/proc/{}/maps", child.id())).unwrap();
    assert!(maps.contains("libxprobe-cupti.so"), "the Agent is mapped");

    // Before ARM the Agent answers without calling CUPTI.
    let snapshot = cupti::snapshot(&socket, TIMEOUT, "xp_inject", 0).expect("SNAPSHOT");
    assert_eq!(snapshot.state, CuptiCaptureState::Idle);
    // ARM enables CUPTI where a driver is installed; without one CUPTI
    // fails and the Agent reports it instead of failing the target.
    let config = CuptiArmConfig {
        record_capacity: 1024,
        capture_mode: CuptiCaptureMode::Exact,
        filters: cupti::all_activity_filters().to_vec(),
    };
    let armed = cupti::arm(&socket, TIMEOUT, "xp_inject", &config).expect("ARM reply");
    assert!(
        matches!(
            (armed.state, armed.stop_reason),
            (CuptiCaptureState::Active, CuptiStopReason::None)
                | (CuptiCaptureState::Failed, CuptiStopReason::CuptiError)
        ),
        "{:?} {:?}",
        armed.state,
        armed.stop_reason
    );
    if armed.state == CuptiCaptureState::Active {
        cupti::stop(&socket, TIMEOUT, "xp_inject", 0).expect("STOP");
    }
    cupti::close(&socket, TIMEOUT, "xp_inject", 0).expect("CLOSE");

    thread::sleep(Duration::from_millis(200));
    assert!(child.try_wait().unwrap().is_none(), "the target survives");
    child.kill().unwrap();
    child.wait().unwrap();
}
