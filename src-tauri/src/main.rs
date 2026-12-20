//! JB-DNS desktop entry point: starts the local API in-process, then opens
//! the Tauri window on the loopback UI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    jb_dns_desktop::run();
}
