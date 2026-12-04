//! The multicall binary: `egresslock` + `egresslock-{setup,verify,start}`
//! dispatched on `argv[0]` (EGL-671, Chunk 1.2a). The root Bash
//! scripts stay frozen; this binary builds under `target/<triple>/release/`.

#![forbid(unsafe_code)]

fn main() {
    std::process::exit(egl_cli::run(std::env::args_os()));
}
