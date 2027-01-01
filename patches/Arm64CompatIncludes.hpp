#pragma once

// Win32 COM headers required by Arm64Compat.inl (must be included in the C++23
// Global Module Fragment before `module LEPShellExt.ExplorerCommand;`).
// <shellapi.h> defines `#define ShellExecute ShellExecuteW`, which collides with
// IShellDispatch2::ShellExecute in <ShlDisp.h>.
#pragma push_macro("ShellExecute")
#undef ShellExecute
#include <ShlObj.h>
#include <ExDisp.h>
#include <ShlDisp.h>
#include <OleAuto.h>
#pragma pop_macro("ShellExecute")
