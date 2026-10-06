# -*- coding: utf-8 -*-
"""
Signature Locator - IDA Pro Plugin
支持在汇编窗口中提取选中机器码生成特征码，使用 XX/?? 作为通配符搜索，
并支持将定位到的特征码一键复制为 C、Python、Go、Rust 语言的特征码扫描函数实现与调用代码。
"""

import sys
import ctypes

try:
    import idaapi
    import ida_kernwin
    import ida_bytes
    import ida_segment
except ImportError:
    idaapi = None
    ida_kernwin = None
    ida_bytes = None
    ida_segment = None

# 尝试导入 Qt 组件 (兼容 IDA 7.x/8.x/9.x 的 PyQt5, PySide2, PySide6, PyQt6)
try:
    from PyQt5 import QtWidgets, QtCore, QtGui
except ImportError:
    try:
        from PySide2 import QtWidgets, QtCore, QtGui
    except ImportError:
        try:
            from PySide6 import QtWidgets, QtCore, QtGui
        except ImportError:
            try:
                from PyQt6 import QtWidgets, QtCore, QtGui
            except ImportError:
                QtWidgets = None
                QtCore = None
                QtGui = None

ACTION_NAME = "sigloc:run"
ACTION_LABEL = "Signature Locator"


def bytes_to_hex(b):
    """字节序列转16进制大写字符串"""
    return " ".join(f"{x:02X}" for x in b)


def get_current_selection_bytes():
    """获取当前反汇编窗口中选中的字节"""
    if not ida_kernwin or not ida_bytes:
        return None, None, None
    ok, start_ea, end_ea = ida_kernwin.read_range_selection(None)
    if not ok or start_ea == idaapi.BADADDR or end_ea <= start_ea:
        ea = ida_kernwin.get_screen_ea()
        if ea == idaapi.BADADDR:
            return None, None, None
        sz = ida_bytes.get_item_size(ea)
        if sz <= 0:
            sz = 1
        start_ea, end_ea = ea, ea + sz
    data = ida_bytes.get_bytes(start_ea, end_ea - start_ea)
    if not data:
        return None, None, None
    return start_ea, end_ea, data


def parse_user_pattern(s):
    """
    解析用户输入的特征码字符串。
    支持 XX, ??, ?, ** 作为通配符。
    返回: (pat: list[int], fixed_mask: list[bool])
    """
    tokens = [t.strip().upper() for t in s.replace(",", " ").split() if t.strip()]
    if not tokens:
        raise ValueError("空特征码")
    pat = []
    fixed_mask = []  # True=固定字节, False=通配字节
    for t in tokens:
        if t in ("XX", "??", "?", "**"):
            pat.append(0)
            fixed_mask.append(False)
        else:
            if len(t) > 2:
                raise ValueError(f"非法字节: {t}")
            try:
                v = int(t, 16)
            except Exception:
                raise ValueError(f"非法字节: {t}")
            if v < 0 or v > 0xFF:
                raise ValueError(f"字节越界: {t}")
            pat.append(v)
            fixed_mask.append(True)
    if not any(fixed_mask):
        raise ValueError("不能全是通配符，至少要有一个固定字节")
    return pat, fixed_mask


def search_pattern_in_segments(pat, fixed_mask):
    """在当前数据库的所有段中搜索特征码"""
    if not ida_segment or not ida_bytes:
        return []
    plen = len(pat)
    matches = []
    seg = ida_segment.get_first_seg()
    while seg:
        start = seg.start_ea
        end = seg.end_ea
        size = end - start
        if size >= plen:
            blob = ida_bytes.get_bytes(start, size)
            if blob:
                mv = memoryview(blob)
                max_i = len(mv) - plen + 1
                for i in range(max_i):
                    ok = True
                    for j in range(plen):
                        if fixed_mask[j] and mv[i + j] != pat[j]:
                            ok = False
                            break
                    if ok:
                        matches.append(start + i)
        seg = ida_segment.get_next_seg(seg.start_ea)
    return matches


# ==============================================================================
# 剪贴板复制工具函数 (Qt + Windows ctypes 双重保障)
# ==============================================================================
def copy_to_clipboard(text: str) -> bool:
    """复制文本至剪贴板"""
    # 1. 尝试 Qt 剪贴板
    if QtWidgets:
        try:
            clipboard = QtWidgets.QApplication.clipboard()
            if clipboard:
                clipboard.setText(text)
                return True
        except Exception:
            pass

    # 2. 尝试 Windows 原生剪贴板 API
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32

        CF_UNICODETEXT = 13
        GMEM_MOVEABLE = 0x0002

        data = text.encode("utf-16le") + b"\x00\x00"
        if not user32.OpenClipboard(None):
            return False
        try:
            user32.EmptyClipboard()
            h_mem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
            if not h_mem:
                return False
            p_mem = kernel32.GlobalLock(h_mem)
            if not p_mem:
                return False
            ctypes.memmove(p_mem, data, len(data))
            kernel32.GlobalUnlock(h_mem)
            user32.SetClipboardData(CF_UNICODETEXT, h_mem)
            return True
        finally:
            user32.CloseClipboard()
    except Exception:
        pass

    return False


# ==============================================================================
# 各语言代码生成器 (C, Python, Go, Rust)
# 数据格式统一满足用户要求:
# typedef struct {
#     unsigned char* bytes; // 提取出的 xx 对应字节
#     int count;            // xx 数量
#     void* address;        // 匹配到的首字节地址
# } MatchResult;
# MatchResult r = pattern_scan(hNtdll, size, pattern);
# ==============================================================================

def generate_c_code(pattern_str: str) -> str:
    """生成 C 语言完整扫描函数与结构体实现"""
    return f"""// ==================== C 语言特征码扫描实现 ====================
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {{
    unsigned char* bytes; // 提取出的 xx 对应字节 (动态分配，使用后需 free)
    int count;            // xx 数量
    void* address;        // 匹配到的首字节地址
}} MatchResult;

/**
 * @brief 内存特征码扫描
 * @param base 搜索起始地址 (如 hNtdll / 模块基址)
 * @param size 搜索内存大小
 * @param pattern 特征码字符串 (例如: "{pattern_str}")
 * @return MatchResult 匹配结果结构体 (若未匹配则 address 为 NULL)
 */
MatchResult pattern_scan(void* base, size_t size, const char* pattern) {{
    MatchResult result = {{ NULL, 0, NULL }};
    if (!base || size == 0 || !pattern) {{
        return result;
    }}

    size_t max_tokens = strlen(pattern) + 1;
    int* pat_bytes = (int*)malloc(max_tokens * sizeof(int));
    int* is_wildcard = (int*)malloc(max_tokens * sizeof(int));
    if (!pat_bytes || !is_wildcard) {{
        if (pat_bytes) free(pat_bytes);
        if (is_wildcard) free(is_wildcard);
        return result;
    }}

    size_t pat_len = 0;
    int wildcard_count = 0;
    const char* p = pattern;

    while (*p) {{
        while (*p == ' ' || *p == ',') p++;
        if (!*p) break;

        // 识别 XX, xx, ??, ?, ** 等通配符
        if ((p[0] == 'X' || p[0] == 'x' || p[0] == '?' || p[0] == '*') &&
            (p[1] == 'X' || p[1] == 'x' || p[1] == '?' || p[1] == '*' || p[1] == ' ' || p[1] == ',' || p[1] == '\\0')) {{
            pat_bytes[pat_len] = 0;
            is_wildcard[pat_len] = 1;
            wildcard_count++;
            if (p[1] == 'X' || p[1] == 'x' || p[1] == '?' || p[1] == '*') p += 2;
            else p += 1;
        }} else {{
            char* end_ptr = NULL;
            long val = strtol(p, &end_ptr, 16);
            if (end_ptr == p) {{
                p++;
                continue;
            }}
            pat_bytes[pat_len] = (int)(val & 0xFF);
            is_wildcard[pat_len] = 0;
            p = end_ptr;
        }}
        pat_len++;
    }}

    if (pat_len == 0 || size < pat_len) {{
        free(pat_bytes);
        free(is_wildcard);
        return result;
    }}

    const unsigned char* mem = (const unsigned char*)base;
    size_t max_offset = size - pat_len;

    for (size_t i = 0; i <= max_offset; i++) {{
        int matched = 1;
        for (size_t j = 0; j < pat_len; j++) {{
            if (!is_wildcard[j] && mem[i + j] != (unsigned char)pat_bytes[j]) {{
                matched = 0;
                break;
            }}
        }}

        if (matched) {{
            result.address = (void*)(mem + i);
            result.count = wildcard_count;
            if (wildcard_count > 0) {{
                result.bytes = (unsigned char*)malloc(wildcard_count);
                if (result.bytes) {{
                    int w_idx = 0;
                    for (size_t j = 0; j < pat_len; j++) {{
                        if (is_wildcard[j]) {{
                            result.bytes[w_idx++] = mem[i + j];
                        }}
                    }}
                }}
            }}
            free(pat_bytes);
            free(is_wildcard);
            return result;
        }}
    }}

    free(pat_bytes);
    free(is_wildcard);
    return result;
}}

// 释放 MatchResult 中的动态分配内存
void free_match_result(MatchResult* r) {{
    if (r && r->bytes) {{
        free(r->bytes);
        r->bytes = NULL;
    }}
}}

// ==================== 调用示例 ====================
void example_usage(void* hNtdll, size_t size) {{
    const char* pattern = "{pattern_str}";
    MatchResult r = pattern_scan(hNtdll, size, pattern);
    if (r.address) {{
        printf("[+] Found at %p, xx count: %d\\n", r.address, r.count);
        for (int i = 0; i < r.count; i++) {{
            printf("    xx[%d] = 0x%02X\\n", i, r.bytes[i]);
        }}
        free_match_result(&r);
    }} else {{
        printf("[-] Pattern not found\\n");
    }}
}}
"""


def generate_c_call(pattern_str: str) -> str:
    """生成 C 语言特征码扫描单行调用代码"""
    return f"""const char* pattern = "{pattern_str}";
MatchResult r = pattern_scan(hNtdll, size, pattern);
if (r.address) {{
    // 匹配成功: r.address 为首字节地址, r.bytes 为提取出的 xx 字节, r.count 为 xx 数量
    free_match_result(&r);
}}"""


def generate_python_code(pattern_str: str) -> str:
    """生成 Python 语言完整扫描函数与类实现"""
    return f"""# ==================== Python 语言特征码扫描实现 ====================
import ctypes
from dataclasses import dataclass
from typing import Optional, Union

@dataclass
class MatchResult:
    bytes: bytearray        # 提取出的 xx 对应字节
    count: int              # xx 数量
    address: Optional[int]  # 匹配到的首字节地址 (None 表示未匹配)

def pattern_scan(base: Union[int, bytes, bytearray], size: int, pattern: str) -> MatchResult:
    \"\"\"
    内存特征码扫描
    :param base: 内存首地址(int)或字节缓冲区(bytes/bytearray)
    :param size: 扫描区域大小
    :param pattern: 特征码字符串 (例如: "{pattern_str}")
    :return: MatchResult
    \"\"\"
    if not base or size <= 0:
        return MatchResult(bytes=bytearray(), count=0, address=None)

    # 读取内存数据
    if isinstance(base, int):
        data = ctypes.string_at(base, size)
    else:
        data = bytes(base[:size])

    tokens = [t.strip().upper() for t in pattern.replace(",", " ").split() if t.strip()]
    if not tokens or len(tokens) > len(data):
        return MatchResult(bytes=bytearray(), count=0, address=None)

    pat_bytes = []
    is_wildcard = []
    wildcard_indices = []

    for idx, t in enumerate(tokens):
        if t in ("XX", "??", "?", "**"):
            pat_bytes.append(0)
            is_wildcard.append(True)
            wildcard_indices.append(idx)
        else:
            pat_bytes.append(int(t, 16))
            is_wildcard.append(False)

    plen = len(pat_bytes)
    max_offset = len(data) - plen

    for i in range(max_offset + 1):
        matched = True
        for j in range(plen):
            if not is_wildcard[j] and data[i + j] != pat_bytes[j]:
                matched = False
                break

        if matched:
            matched_addr = (base + i) if isinstance(base, int) else i
            extracted = bytearray(data[i + j] for j in wildcard_indices)
            return MatchResult(bytes=extracted, count=len(wildcard_indices), address=matched_addr)

    return MatchResult(bytes=bytearray(), count=0, address=None)

# ==================== 调用示例 ====================
pattern = "{pattern_str}"
r = pattern_scan(hNtdll, size, pattern)
if r.address is not None:
    addr_str = f"0x{{r.address:X}}" if isinstance(r.address, int) else str(r.address)
    print(f"[+] Found at: {{addr_str}}, xx count: {{r.count}}")
    print(f"    Extracted bytes: {{' '.join(f'{{b:02X}}' for b in r.bytes)}}")
else:
    print("[-] Pattern not found")
"""


def generate_python_call(pattern_str: str) -> str:
    """生成 Python 语言特征码扫描单行调用代码"""
    return f"""pattern = "{pattern_str}"
r = pattern_scan(hNtdll, size, pattern)
if r.address is not None:
    # 匹配成功: r.address 为首字节地址, r.bytes 为提取出的 xx 字节, r.count 为 xx 数量
    pass"""


def generate_go_code(pattern_str: str) -> str:
    """生成 Go 语言完整扫描函数与结构体实现"""
    return f"""// ==================== Go 语言特征码扫描实现 ====================
package main

import (
	"fmt"
	"strconv"
	"strings"
	"unsafe"
)

type MatchResult struct {{
	Bytes   []byte         // 提取出的 xx 对应字节
	Count   int            // xx 数量
	Address unsafe.Pointer // 匹配到的首字节地址
}}

// pattern_scan 特征码搜索函数
// base: 扫描起始地址 (如 hNtdll)
// size: 扫描区域大小
// pattern: 特征码字符串 (例如: "{pattern_str}")
func pattern_scan(base unsafe.Pointer, size uintptr, pattern string) MatchResult {{
	if base == nil || size == 0 {{
		return MatchResult{{}}
	}}

	tokens := strings.Fields(strings.ReplaceAll(pattern, ",", " "))
	type patElem struct {{
		val        byte
		isWildcard bool
	}}

	elems := make([]patElem, 0, len(tokens))
	wildcardCount := 0

	for _, t := range tokens {{
		upper := strings.ToUpper(t)
		if upper == "XX" || upper == "??" || upper == "?" || upper == "**" {{
			elems = append(elems, patElem{{val: 0, isWildcard: true}})
			wildcardCount++
		}} else {{
			v, err := strconv.ParseUint(upper, 16, 8)
			if err != nil {{
				continue
			}}
			elems = append(elems, patElem{{val: byte(v), isWildcard: false}})
		}}
	}}

	pLen := len(elems)
	if pLen == 0 || uintptr(pLen) > size {{
		return MatchResult{{}}
	}}

	// 将指针转换为 byte 切片进行快速匹配
	data := unsafe.Slice((*byte)(base), size)
	maxI := int(size) - pLen

	for i := 0; i <= maxI; i++ {{
		matched := true
		for j := 0; j < pLen; j++ {{
			if !elems[j].isWildcard && data[i+j] != elems[j].val {{
				matched = false
				break
			}}
		}}

		if matched {{
			extracted := make([]byte, 0, wildcardCount)
			for j := 0; j < pLen; j++ {{
				if elems[j].isWildcard {{
					extracted = append(extracted, data[i+j])
				}}
			}}
			return MatchResult{{
				Bytes:   extracted,
				Count:   wildcardCount,
				Address: unsafe.Pointer(&data[i]),
			}}
		}}
	}}

	return MatchResult{{}}
}}

// ==================== 调用示例 ====================
func exampleUsage(hNtdll unsafe.Pointer, size uintptr) {{
	pattern := "{pattern_str}"
	r := pattern_scan(hNtdll, size, pattern)
	if r.Address != nil {{
		fmt.Printf("[+] Found at %p, xx count: %d\\n", r.Address, r.Count)
		fmt.Printf("    Extracted bytes: % X\\n", r.Bytes)
	}} else {{
		fmt.Println("[-] Pattern not found")
	}}
}}
"""


def generate_go_call(pattern_str: str) -> str:
    """生成 Go 语言特征码扫描单行调用代码"""
    return f"""pattern := "{pattern_str}"
r := pattern_scan(hNtdll, size, pattern)
if r.Address != nil {{
	// 匹配成功: r.Address 为首字节地址, r.Bytes 为提取出的 xx 字节, r.Count 为 xx 数量
}}"""


def generate_rust_code(pattern_str: str) -> str:
    """生成 Rust 语言完整扫描函数与结构体实现"""
    return f"""// ==================== Rust 语言特征码扫描实现 ====================
use std::ffi::c_void;

#[derive(Debug, Clone)]
pub struct MatchResult {{
    pub bytes: Vec<u8>,         // 提取出的 xx 对应字节
    pub count: usize,           // xx 数量
    pub address: *const c_void, // 匹配到的首字节地址
}}

/// 特征码搜索函数
/// # Safety
/// base 必须是指向至少为 size 大小的有效内存区域
pub unsafe fn pattern_scan(base: *const c_void, size: usize, pattern: &str) -> MatchResult {{
    if base.is_null() || size == 0 {{
        return MatchResult {{
            bytes: Vec::new(),
            count: 0,
            address: std::ptr::null(),
        }};
    }}

    struct PatElem {{
        val: u8,
        is_wildcard: bool,
    }}

    let mut elems = Vec::new();
    let mut wildcard_count = 0;

    for token in pattern.replace(',', " ").split_whitespace() {{
        let t = token.to_ascii_uppercase();
        if t == "XX" || t == "??" || t == "?" || t == "**" {{
            elems.push(PatElem {{ val: 0, is_wildcard: true }});
            wildcard_count += 1;
        }} else if let Ok(val) = u8::from_str_radix(&t, 16) {{
            elems.push(PatElem {{ val, is_wildcard: false }});
        }}
    }}

    let plen = elems.len();
    if plen == 0 || plen > size {{
        return MatchResult {{
            bytes: Vec::new(),
            count: 0,
            address: std::ptr::null(),
        }};
    }}

    let mem = std::slice::from_raw_parts(base as *const u8, size);
    let max_offset = size - plen;

    for i in 0..=max_offset {{
        let mut matched = true;
        for (j, elem) in elems.iter().enumerate() {{
            if !elem.is_wildcard && mem[i + j] != elem.val {{
                matched = false;
                break;
            }}
        }}

        if matched {{
            let mut extracted = Vec::with_capacity(wildcard_count);
            for (j, elem) in elems.iter().enumerate() {{
                if elem.is_wildcard {{
                    extracted.push(mem[i + j]);
                }}
            }}
            return MatchResult {{
                bytes: extracted,
                count: wildcard_count,
                address: (base as *const u8).add(i) as *const c_void,
            }};
        }}
    }}

    MatchResult {{
        bytes: Vec::new(),
        count: 0,
        address: std::ptr::null(),
    }}
}}

// ==================== 调用示例 ====================
unsafe fn example_usage(h_ntdll: *const c_void, size: usize) {{
    let pattern = "{pattern_str}";
    let r = pattern_scan(h_ntdll, size, pattern);
    if !r.address.is_null() {{
        println!("[+] Found at {{:?}}, xx count: {{}}", r.address, r.count);
        println!("    Extracted bytes: {{:02X?}}", r.bytes);
    }} else {{
        println!("[-] Pattern not found");
    }}
}}
"""


def generate_rust_call(pattern_str: str) -> str:
    """生成 Rust 语言特征码扫描单行调用代码"""
    return f"""let pattern = "{pattern_str}";
let r = unsafe {{ pattern_scan(hNtdll, size, pattern) }};
if !r.address.is_null() {{
    // 匹配成功: r.address 为首字节地址, r.bytes 为提取出的 xx 字节, r.count 为 xx 数量
}}"""


# ==============================================================================
# UI 交互对话框 (Qt 界面)
# ==============================================================================
if QtWidgets:
    class PatternExportDialog(QtWidgets.QDialog):
        """特征码多语言代码导出与复制窗口"""

        def __init__(self, pattern_str, var_text, hit_count, start_ea=None, end_ea=None, parent=None):
            super().__init__(parent)
            self.pattern_str = pattern_str
            self.var_text = var_text
            self.hit_count = hit_count
            self.start_ea = start_ea
            self.end_ea = end_ea

            self.setWindowTitle("Signature Locator - 特征码代码导出与复制")
            self.resize(880, 660)

            # 准备各语言代码
            self.codes = {
                "C": generate_c_code(pattern_str),
                "Python": generate_python_code(pattern_str),
                "Go": generate_go_code(pattern_str),
                "Rust": generate_rust_code(pattern_str),
            }
            self.calls = {
                "C": generate_c_call(pattern_str),
                "Python": generate_python_call(pattern_str),
                "Go": generate_go_call(pattern_str),
                "Rust": generate_rust_call(pattern_str),
            }

            self._init_ui()

        def _init_ui(self):
            main_layout = QtWidgets.QVBoxLayout(self)
            main_layout.setSpacing(10)
            main_layout.setContentsMargins(15, 15, 15, 15)

            # 1. 结果信息卡片 (GroupBox)
            info_group = QtWidgets.QGroupBox("定位结果概要 (Scan Summary)")
            info_layout = QtWidgets.QGridLayout(info_group)
            info_layout.setSpacing(8)

            # 特征码展示
            lbl_pat = QtWidgets.QLabel("目标特征码:")
            txt_pat = QtWidgets.QLineEdit(self.pattern_str)
            txt_pat.setReadOnly(True)
            txt_pat.setStyleSheet("font-weight: bold; font-family: Consolas, monospace;")
            info_layout.addWidget(lbl_pat, 0, 0)
            info_layout.addWidget(txt_pat, 0, 1)

            # XX 字节展示
            lbl_var = QtWidgets.QLabel("通配符(XX)字节:")
            txt_var = QtWidgets.QLineEdit(self.var_text)
            txt_var.setReadOnly(True)
            txt_var.setStyleSheet("font-family: Consolas, monospace;")
            btn_copy_var = QtWidgets.QPushButton("复制 XX 字节")
            btn_copy_var.clicked.connect(self._copy_var_bytes)
            var_row = QtWidgets.QHBoxLayout()
            var_row.addWidget(txt_var)
            var_row.addWidget(btn_copy_var)
            info_layout.addWidget(lbl_var, 1, 0)
            info_layout.addLayout(var_row, 1, 1)

            # 命中统计
            range_info = f" (选区: {self.start_ea:08X} - {self.end_ea:08X})" if self.start_ea is not None else ""
            lbl_hits = QtWidgets.QLabel(f"共命中 <b>{self.hit_count}</b> 处匹配{range_info}")
            info_layout.addWidget(lbl_hits, 2, 1)

            main_layout.addWidget(info_group)

            # 2. 快捷复制代码工具栏 (Quick Copy Buttons)
            quick_group = QtWidgets.QGroupBox("一键复制完整代码 (Quick Copy Full Implementation)")
            quick_layout = QtWidgets.QHBoxLayout(quick_group)
            quick_layout.setSpacing(10)

            for lang in ["C", "Python", "Go", "Rust"]:
                btn = QtWidgets.QPushButton(f"📋 复制 {lang} 代码")
                btn.setFixedHeight(30)
                btn.setStyleSheet("font-weight: bold;")
                btn.clicked.connect(lambda _, l=lang: self._copy_full_code(l))
                quick_layout.addWidget(btn)

            main_layout.addWidget(quick_group)

            # 3. 标签页预览各语言代码 (TabWidget)
            self.tabs = QtWidgets.QTabWidget()
            for lang, tab_title in [("C", "C / C++"), ("Python", "Python"), ("Go", "Go"), ("Rust", "Rust")]:
                tab_page = QtWidgets.QWidget()
                tab_layout = QtWidgets.QVBoxLayout(tab_page)
                tab_layout.setContentsMargins(8, 8, 8, 8)

                # 代码预览文本框
                edit = QtWidgets.QPlainTextEdit()
                edit.setReadOnly(True)
                edit.setPlainText(self.codes[lang])
                edit.setStyleSheet(
                    "font-family: Consolas, 'Courier New', monospace; "
                    "font-size: 10pt; background-color: #1e1e1e; color: #d4d4d4;"
                )
                tab_layout.addWidget(edit)

                # 底部操作按钮
                btn_row = QtWidgets.QHBoxLayout()
                btn_copy_full = QtWidgets.QPushButton(f"📋 复制 {lang} 完整实现与示例")
                btn_copy_full.clicked.connect(lambda _, l=lang: self._copy_full_code(l))
                btn_copy_call = QtWidgets.QPushButton(f"📋 仅复制 {lang} 调用片段 (MatchResult r = ...)")
                btn_copy_call.clicked.connect(lambda _, l=lang: self._copy_call_code(l))

                btn_row.addWidget(btn_copy_full)
                btn_row.addWidget(btn_copy_call)
                btn_row.addStretch()
                tab_layout.addLayout(btn_row)

                self.tabs.addTab(tab_page, tab_title)

            main_layout.addWidget(self.tabs)

            # 4. 底部状态反馈栏与关闭按钮
            bottom_layout = QtWidgets.QHBoxLayout()
            self.status_lbl = QtWidgets.QLabel("就绪。可在上方切换语言预览或直接点击复制。")
            self.status_lbl.setStyleSheet("color: #4CAF50; font-weight: bold;")
            bottom_layout.addWidget(self.status_lbl)

            bottom_layout.addStretch()
            btn_close = QtWidgets.QPushButton("关闭 (Close)")
            btn_close.clicked.connect(self.accept)
            bottom_layout.addWidget(btn_close)

            main_layout.addLayout(bottom_layout)

        def _set_status(self, msg: str):
            self.status_lbl.setText(msg)

        def _copy_var_bytes(self):
            if copy_to_clipboard(self.var_text):
                self._set_status(f"✓ 已复制 XX 字节到剪贴板: {self.var_text}")

        def _copy_full_code(self, lang: str):
            code = self.codes.get(lang, "")
            if copy_to_clipboard(code):
                self._set_status(f"✓ 已成功复制 [{lang}] 完整特征码扫描代码到剪贴板！")

        def _copy_call_code(self, lang: str):
            snippet = self.calls.get(lang, "")
            if copy_to_clipboard(snippet):
                self._set_status(f"✓ 已成功复制 [{lang}] 调用代码片段到剪贴板！")


def show_export_dialog(pattern_str, var_text, hit_count, start_ea, end_ea):
    """显示特征码导出对话框，具备无 Qt 时的回退方案"""
    if QtWidgets:
        dlg = PatternExportDialog(
            pattern_str=pattern_str,
            var_text=var_text,
            hit_count=hit_count,
            start_ea=start_ea,
            end_ea=end_ea
        )
        if hasattr(dlg, "exec_"):
            dlg.exec_()
        else:
            dlg.exec()
        return

    # 回退方案 (未安装 PyQt 或无界面环境)
    if ida_kernwin:
        btn = ida_kernwin.ask_buttons(
            "复制 C 代码",
            "复制 Python 代码",
            "复制 Go 代码",
            0,
            f"共命中 {hit_count} 处。\nXX 对应字节: {var_text}\n请选择要复制到剪贴板的代码语言 (Cancel取消):"
        )
        if btn == 1:
            copy_to_clipboard(generate_c_code(pattern_str))
            ida_kernwin.info("已复制 C 语言扫描函数代码到剪贴板！")
        elif btn == 0:
            copy_to_clipboard(generate_python_code(pattern_str))
            ida_kernwin.info("已复制 Python 扫描函数代码到剪贴板！")
        elif btn == -1:
            copy_to_clipboard(generate_go_code(pattern_str))
            ida_kernwin.info("已复制 Go 扫描函数代码到剪贴板！")


def run_sig_locator():
    """插件主要执行流程"""
    start_ea, end_ea, sel = get_current_selection_bytes()
    default_pattern = bytes_to_hex(sel) if sel else ""

    user_input = ida_kernwin.ask_str(
        default_pattern, 0,
        "请输入特征码，可使用 XX/?? 作为通配符"
    ) if ida_kernwin else default_pattern

    if not user_input or not user_input.strip():
        return 0

    try:
        pat, fixed_mask = parse_user_pattern(user_input)
    except ValueError as e:
        if ida_kernwin:
            ida_kernwin.warning(f"特征码格式错误: {e}")
        return 0

    # 支持反汇编选中，也支持手动自由输入任意长度特征码
    clean_pat = user_input.strip()
    matches = search_pattern_in_segments(pat, fixed_mask)
    hit_count = len(matches)

    # 提取通配符 (XX / ??) 对应位置的真实字节
    wildcard_indices = [i for i, is_fixed in enumerate(fixed_mask) if not is_fixed]
    if not wildcard_indices:
        var_text = "(无通配符位)"
    elif hit_count > 0 and ida_bytes:
        # 优先从首个匹配地址读取内存中实际对应的通配符字节
        first_hit = matches[0]
        hit_bytes = ida_bytes.get_bytes(first_hit, len(pat))
        if hit_bytes:
            extracted = [hit_bytes[i] for i in wildcard_indices]
            var_text = bytes_to_hex(extracted)
        else:
            var_text = "(无法读取内存)"
    elif sel and len(sel) == len(pat):
        extracted = [sel[i] for i in wildcard_indices]
        var_text = bytes_to_hex(extracted)
    else:
        var_text = "(未匹配/需匹配后提取)"

    # 确定用于界面展示的地址区间
    if sel and len(sel) == len(pat) and start_ea is not None:
        display_start, display_end = start_ea, end_ea
    elif hit_count > 0:
        display_start, display_end = matches[0], matches[0] + len(pat)
    else:
        display_start, display_end = None, None

    # 控制台日志输出
    if ida_kernwin:
        ida_kernwin.msg("\n[sigloc] ==============================\n")
        if display_start is not None and display_end is not None:
            ida_kernwin.msg(f"[sigloc] Range    : {display_start:08X}-{display_end:08X}\n")
        ida_kernwin.msg(f"[sigloc] Pattern  : {clean_pat}\n")
        ida_kernwin.msg(f"[sigloc] XX bytes : {var_text}\n")
        ida_kernwin.msg(f"[sigloc] Hits     : {hit_count}\n")

    if hit_count == 0:
        if ida_kernwin:
            ida_kernwin.msg("[sigloc] 未找到匹配。\n")
            ask = ida_kernwin.ask_yn(
                0,
                f"未在内存段中找到匹配。\nXX对应字节: {var_text}\n\n是否仍需打开代码生成窗口以复制扫描函数？"
            )
            if ask == 1:
                show_export_dialog(clean_pat, var_text, 0, display_start, display_end)
        return 1

    preview_n = min(50, hit_count)
    if ida_kernwin:
        for i in range(preview_n):
            hit_ea = matches[i]
            if wildcard_indices and ida_bytes:
                h_blob = ida_bytes.get_bytes(hit_ea, len(pat))
                if h_blob:
                    ext = bytes_to_hex([h_blob[j] for j in wildcard_indices])
                    ida_kernwin.msg(f"[sigloc] {i+1:>3}: {hit_ea:08X} (XX: {ext})\n")
                    continue
            ida_kernwin.msg(f"[sigloc] {i+1:>3}: {hit_ea:08X}\n")
        if hit_count > preview_n:
            ida_kernwin.msg(f"[sigloc] ... 其余 {hit_count - preview_n} 项未显示\n")

        # 打印快捷调用代码至 Output window
        ida_kernwin.msg("[sigloc] ---------- 快速调用代码 ----------\n")
        ida_kernwin.msg(f"[sigloc] C:      MatchResult r = pattern_scan(hNtdll, size, \"{clean_pat}\");\n")
        ida_kernwin.msg(f"[sigloc] Python: r = pattern_scan(hNtdll, size, \"{clean_pat}\")\n")
        ida_kernwin.msg(f"[sigloc] Go:     r := pattern_scan(hNtdll, size, \"{clean_pat}\")\n")
        ida_kernwin.msg(f"[sigloc] Rust:   let r = unsafe {{ pattern_scan(hNtdll, size, \"{clean_pat}\") }};\n")
        ida_kernwin.msg("[sigloc] ====================================\n")

    # 弹出代码导出窗口
    show_export_dialog(clean_pat, var_text, hit_count, display_start, display_end)
    return 1


# ==============================================================================
# IDA 插件注册与动作钩子
# ==============================================================================
if ida_kernwin:
    class SigLocActionHandler(ida_kernwin.action_handler_t):
        def activate(self, ctx):
            run_sig_locator()
            return 1

        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS

    class SigLocUIHooks(ida_kernwin.UI_Hooks):
        def finish_populating_widget_popup(self, widget, popup_handle, ctx):
            if ida_kernwin.get_widget_type(widget) == ida_kernwin.BWN_DISASM:
                ida_kernwin.attach_action_to_popup(widget, popup_handle, ACTION_NAME, None)

    class sig_locator_plugin_t(idaapi.plugin_t):
        flags = idaapi.PLUGIN_KEEP
        comment = "Signature locator with XX wildcard and multi-language code export"
        help = "Select bytes in disasm, right click -> Signature Locator"
        wanted_name = "Signature Locator"
        wanted_hotkey = ""

        def init(self):
            self._hooks = SigLocUIHooks()
            self._hooks.hook()
            desc = ida_kernwin.action_desc_t(
                ACTION_NAME,
                ACTION_LABEL,
                SigLocActionHandler(),
                None,
                "Locate signature with XX mask & export code",
                -1
            )
            ok = ida_kernwin.register_action(desc)
            if not ok:
                ida_kernwin.warning("Signature Locator: register_action failed")
                return idaapi.PLUGIN_SKIP
            return idaapi.PLUGIN_KEEP

        def term(self):
            try:
                if hasattr(self, "_hooks") and self._hooks:
                    self._hooks.unhook()
            except Exception:
                pass
            ida_kernwin.unregister_action(ACTION_NAME)

        def run(self, arg):
            run_sig_locator()

    def PLUGIN_ENTRY():
        return sig_locator_plugin_t()