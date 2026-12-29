#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]
#![deny(unsafe_code)]

mod cli;
mod fanvil;
mod gui;
mod icons;
mod network;
mod vendors;

#[cfg(windows)]
#[allow(unsafe_code)]
fn attach_parent_console() {
    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(first) = args.get(1)
        && matches!(
            first.as_str(),
            "scan" | "probe" | "provision" | "curl" | "help" | "-h" | "--help"
        )
    {
        #[cfg(windows)]
        attach_parent_console();
        let code = cli::run(&args[1..]);
        std::process::exit(code);
    }

    gui::run();
}
