#!/usr/bin/env bash
# AgentOS 自动化冒烟：前端构建 + Rust 检查/单测（需系统 GUI 库：
# libgtk-3-dev libwebkit2gtk-4.1-dev libpipewire-0.3-dev 等）。
# 图形界面与真实登录账号派发回填需在桌面环境手动实测，见 docs/阶段进展.md。
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== frontend build =="
npm run build
echo "== cargo check =="
(cd src-tauri && cargo check)
echo "== agentos unit tests =="
(cd src-tauri && cargo test agentos::)
echo "SMOKE OK"
