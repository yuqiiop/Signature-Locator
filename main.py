import idaapi
import ida_kernwin
import ida_bytes
import ida_segment
ACTION_NAME = "sigloc:run"
ACTION_LABEL = "Signature Locator"
def bytes_to_hex(b):
    return " ".join(f"{x:02X}" for x in b)
def get_current_selection_bytes():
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
def run_sig_locator():
    start_ea, end_ea, sel = get_current_selection_bytes()
    if sel is None:
        ida_kernwin.warning("未获取到选中字节，请在汇编窗口中先选中一段机器码。")
        return 0
    default_pattern = bytes_to_hex(sel)
    user_input = ida_kernwin.ask_str(default_pattern, 0,
                                     "请输入特征码，可使用 XX/?? 作为通配符")
    if user_input is None:
        return 0
    try:
        pat, fixed_mask = parse_user_pattern(user_input)
    except ValueError as e:
        ida_kernwin.warning(f"特征码格式错误: {e}")
        return 0
    if len(pat) != len(sel):
        ida_kernwin.warning(
            f"长度不一致：选中字节长度={len(sel)}，输入模板长度={len(pat)}。\n"
            "请保证模板长度与选中机器码长度一致。"
        )
        return 0
    variable_bytes = [sel[i] for i, is_fixed in enumerate(fixed_mask) if not is_fixed]
    var_text = bytes_to_hex(variable_bytes) if variable_bytes else "(无通配符位)"
    matches = search_pattern_in_segments(pat, fixed_mask)
    hit_count = len(matches)
    ida_kernwin.msg("\n[sigloc] ==============================\n")
    ida_kernwin.msg(f"[sigloc] Selection: {start_ea:08X}-{end_ea:08X}\n")
    ida_kernwin.msg(f"[sigloc] Pattern  : {user_input}\n")
    ida_kernwin.msg(f"[sigloc] XX bytes : {var_text}\n")
    ida_kernwin.msg(f"[sigloc] Hits     : {hit_count}\n")
    if hit_count == 0:
        ida_kernwin.info(f"未找到匹配。\nXX对应字节: {var_text}")
        return 1
    preview_n = min(50, hit_count)
    for i in range(preview_n):
        ida_kernwin.msg(f"[sigloc] {i+1:>3}: {matches[i]:08X}\n")
    if hit_count > preview_n:
        ida_kernwin.msg(f"[sigloc] ... 其余 {hit_count - preview_n} 项未显示\n")
    ida_kernwin.info(f"共命中 {hit_count} 处。\nXX对应字节: {var_text}\n详情已输出到 Output window。")
    default_jump = matches[0]
    chosen = ida_kernwin.ask_addr(default_jump,
                                  f"命中 {hit_count} 处，输入要跳转的地址（默认 {default_jump:08X}）")
    if chosen != idaapi.BADADDR:
        if chosen in matches:
            ida_kernwin.jumpto(chosen)
        else:
            ida_kernwin.warning("输入地址不在命中列表中。")
    return 1
class SigLocActionHandler(ida_kernwin.action_handler_t):
    def activate(self, ctx):
        run_sig_locator()
        return 1
    def update(self, ctx):
        if ctx.widget_type == ida_kernwin.BWN_DISASM:
            return ida_kernwin.AST_ENABLE_FOR_WIDGET
        return ida_kernwin.AST_DISABLE_FOR_WIDGET
class SigLocUIHooks(ida_kernwin.UI_Hooks):
    def finish_populating_widget_popup(self, widget, popup_handle, ctx):
        if ida_kernwin.get_widget_type(widget) == ida_kernwin.BWN_DISASM:
            ida_kernwin.attach_action_to_popup(widget, popup_handle, ACTION_NAME, None)
class sig_locator_plugin_t(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "Signature locator with XX wildcard"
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
            "Locate signature with XX mask",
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