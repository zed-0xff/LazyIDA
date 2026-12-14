from __future__ import division
from __future__ import print_function
from struct import unpack

import re

# this plugin requires IDA 7.4 or newer
try:
    import idaapi
    import idautils
    import idc
    import ida_bytes
    import ida_funcs
    import ida_hexrays
    import ida_idp
    import ida_kernwin
    import ida_pro
    import ida_typeinf
    import ida_ua
    import ida_auto

    SUPPORTED_IDA = ida_pro.IDA_SDK_VERSION >= 740

    if idaapi.is_idaq():
        if ida_pro.IDA_SDK_VERSION >= 920:
            from PySide6.QtWidgets import QApplication, QComboBox
        else:
            from PyQt5.Qt import QApplication
            from PyQt5.QtWidgets import QComboBox
except Exception as e:
    print(e)
    SUPPORTED_IDA = False

PLUGIN_VERSION = "1.1.1"

ACTION_CONVERT = ["lazyida:convert%d" % i for i in range(10)]
ACTION_SCANVUL = "lazyida:scanvul"
ACTION_COPYEA = "lazyida:copyea"
ACTION_COPYFO = "lazyida:copyfo"
ACTION_GOTOCLIPEA = "lazyida:gotoclipea"
ACTION_GOTOCLIPFO = "lazyida:gotoclipfo"
ACTION_XORDATA = "lazyida:xordata"
ACTION_FILLNOP = "lazyida:fillnop"
ACTION_MAKESTR_16 = "lazyida:makestr16"
ACTION_DELETE_FUNC_OR_CHUNK = "lazyida:deletefuncorchunk"

ACTION_HX_REMOVERETTYPE = "lazyida:hx_removerettype"
ACTION_HX_COPYEA = "lazyida:hx_copyea"
ACTION_HX_COPYFO = "lazyida:hx_copyfo"
ACTION_HX_COPYNAME = "lazyida:hx_copyname"
ACTION_HX_GOTOCLIPEA = "lazyida:hx_gotoclipea"
ACTION_HX_GOTOCLIPFO = "lazyida:hx_gotoclipfo"
ACTION_HX_SETPREFIX = "lazyida:hx_setprefix"
ACTION_HX_SETPARENTPREFIX = "lazyida:hx_setparentprefix"
ACTION_HX_RENAMEFUNC= "lazyida:hx_renamefunc"
ACTION_HX_AUTO_FIX_FUNC = "lazyida:hx_auto_fix_func"
ACTION_HX_ANNOTATE_CALLS = "lazyida:hx_annotate_calls"
ACTION_TOGGLE_NO_AUTOPREFIX = "lazyida:toggle_no_autoprefix"

# Per-database flag (stored in the IDB via a netnode): when set, functions are
# NOT automatically renamed to "<FirstArgStruct>::<name>".
FLAG_NETNODE = "$ lazyida"
FLAG_NO_AUTOPREFIX_TAG = 0x4E50  # arbitrary altval index


def is_autoprefix_disabled():
    try:
        import ida_netnode
        node = ida_netnode.netnode(FLAG_NETNODE, 0, False)
        return bool(node != ida_netnode.BADNODE and node.altval(FLAG_NO_AUTOPREFIX_TAG))
    except Exception:
        return False


def set_autoprefix_disabled(value):
    import ida_netnode
    node = ida_netnode.netnode(FLAG_NETNODE, 0, True)
    if value:
        node.altset(FLAG_NO_AUTOPREFIX_TAG, 1)
    else:
        node.altdel(FLAG_NO_AUTOPREFIX_TAG)

_toggle_attached = False


def attach_toggle_menu():
    """Attach the toggle to a menu; retried from ready_to_run since the menus may not exist at plugin init."""
    global _toggle_attached
    if _toggle_attached:
        return True
    for menu_path in ("Extensions/", "Edit/Plugins/"):
        if idaapi.attach_action_to_menu(menu_path, ACTION_TOGGLE_NO_AUTOPREFIX, idaapi.SETMENU_APP):
            print("[LazyIDA] toggle menu item attached to %s" % menu_path)
            _toggle_attached = True
            break
    return _toggle_attached


u16 = lambda x: unpack("<H", x)[0]
u32 = lambda x: unpack("<I", x)[0]
u64 = lambda x: unpack("<Q", x)[0]

ARCH = 0
BITS = 0

def copy_to_clip(data):
    QApplication.clipboard().setText(data)

def clip_text():
    return QApplication.clipboard().text()

def parse_location(loc, is_fo=False):
    is_named = False
    ascii_text = ""
    try:
        loc = int(loc, 16)
        if is_fo:
            loc = idaapi.get_fileregion_ea(loc)
    except ValueError:
        try:
            ascii_text = loc.encode(encoding="ascii",errors="replace").decode(encoding="ascii").strip()
            loc = idc.get_name_ea_simple(ascii_text)
            is_named = True
        except:
            return idaapi.BADADDR
    return loc, is_named, ascii_text

def replace_nonprintables_with_space(s):
    # Replace all consecutive non-printable characters with a space
    return re.sub(r'[^\x20-\x7E]+', ' ', s)

# ea can either be ea or ida_hexrays.cfuncptr_t
def get_func_this_type(ea):
    if isinstance(ea, ida_hexrays.cfuncptr_t):
        cfunc = ea
    else:
        cfunc = ida_hexrays.decompile(ea)
        if not cfunc:
            print(f"Failed to decompile function at {ea:#x}.")
            return

    # Get the current function type
    func_tinfo = cfunc.type
    if not func_tinfo.is_func():
        print(f"Function type at {ea:#x} is invalid.")
        return

    # Check if the calling convention is __thiscall
    func_details = ida_typeinf.func_type_data_t()
    if not func_tinfo.get_func_details(func_details):
        print("Failed to get function details.")
        return

    if len(func_details) == 0:
        return # no-arg function

    type = func_details[0].type
    if type == None or type.is_unknown() or not type.is_correct():
        return

    if not type.is_ptr():
        return

    pointed_type = type.get_pointed_object()
    if not pointed_type.is_struct():
        return

    if not type.dstr().endswith('*'): # HWND
        return

    # Create a new tinfo_t object and copy the type to avoid GC issues
    # The original type reference may become invalid when func_details goes out of scope
    # Use copy() method to create a proper copy that won't be garbage collected
    result_type = type.copy()
    return result_type

# new_type can either be string or tinfo_t
def try_set_first_arg_type(ea, new_type):
    # Decompile the function
    cfunc = ida_hexrays.decompile(ea)
    if not cfunc:
        print(f"Failed to decompile function at {ea:#x}.")
        return

    # TODO: get calling convention in a better way
    dcl = cfunc.print_dcl()
    if not ('__thiscall ' in dcl or '__fastcall ' in dcl):
        return

    # Get the current function type
    func_tinfo = cfunc.type
    if not func_tinfo.is_func():
        print(f"Function type at {ea:#x} is invalid.")
        return

    # Check if the calling convention is __thiscall
    func_details = ida_typeinf.func_type_data_t()
    if not func_tinfo.get_func_details(func_details):
        print("Failed to get function details.")
        return

    # not in IDA9
    #calling_convention = func_details.cc
    #if calling_convention != ida_typeinf.CM_CC_THISCALL and calling_convention != ida_typeinf.CM_CC_FASTCALL:
    #    print(f"[?] Function at {ea:#x} does not use __thiscall convention.")
    #    return

    new_arg_name = None
    new_arg_type = None

    if isinstance(new_type, str):
        # Parse the new argument type
        new_arg_type = ida_typeinf.tinfo_t()
        til = ida_typeinf.get_idati()
        type_decl = f"{new_type};"
        parsed = ida_typeinf.idc_parse_decl(til, type_decl, idc.PT_SIL) # PT_SIL = silent
        if parsed:
            if not new_arg_type.deserialize(til, parsed[1], None, None):
                print(f"Failed to deserialize type: {new_type}")
                return
        else:
            if new_type.endswith('*'):
                # ends with '*', but idc_parse_decl() failed, so it maybe a smth like "CUtlMemory<S80> *"
                struct_name = new_type[:-1].strip()
                sid = idc.get_struc_id(struct_name)
                if sid == idaapi.BADADDR:
                    print(f"[?] Failed to find struct: {struct_name}")
                    return
                struct_type = ida_typeinf.tinfo_t()
                if not struct_type.get_type_by_tid(sid):
                    print(f"[?] Failed to parse struct type: {struct_name}")
                    return
                if not new_arg_type.create_ptr(struct_type):
                    print(f"[?] Failed to create pointer type for struct: {struct_name}")
                    return
                # now new_arg_type should be struct_name* as expected
            else:
                print(f"[?] Failed to parse type: {new_type}")
                return

    elif isinstance(new_type, ida_typeinf.tinfo_t):
        new_arg_type = new_type

    # Get the current type of the first argument
    cur_arg_type = func_details[0].type
    if cur_arg_type.equals_to(new_arg_type):
        return

    # Change the first argument's type
    func_details[0].type = new_arg_type

    # Change the first argument's name
    if new_arg_name:
        func_details[0].name = new_arg_name
    elif func_details[0].name == "a1" or func_details[0].name == "result":
        func_details[0].name = "this"

    # Create the new function type
    new_func_tinfo = ida_typeinf.tinfo_t()
    if not new_func_tinfo.create_func(func_details):
        print("Failed to create new function type.")
        return

    # print(f"[d] ea={ea}, tinfo={new_func_tinfo}, new_arg_name={new_arg_name}, new_arg_type={new_arg_type}")
    if idaapi.apply_tinfo(ea, new_func_tinfo, idaapi.TINFO_GUESSED):
        ida_hexrays.decompile(ea) # update refs without opening the func
        return True

def recursive_decompile(ea=None, depth=1, visited=None):
    """
    Process the given function and recursively process functions it calls using both
    assembly and pseudocode.

    Args:
        ea (int): Address of the function to process.
        depth (int): Depth of recursion. If 0, stop recursion.
        visited (set): Set of already visited functions to avoid loops.
    """

    is_root = False
    if visited is None:
        is_root = True
        visited = set()  # Initialize the visited set on the first call
        if ea is None:
            # decompile currently open hexrays function
            viewer = idaapi.get_current_viewer()
            vdui = idaapi.get_widget_vdui(viewer)
            ea = vdui.cfunc.entry_ea
            if ea == idaapi.BADADDR:
                print("[!] cannot get current ea")

    if depth < 0 or ea in visited:
        return

    # Mark the function as visited
    visited.add(ea)

    # Get the name of the current function for display
    func_name = idc.get_func_name(ea)
    # print(f"[.] {hex(ea)}: #{func_name}")

    # --- Process via Assembly ---
    func = idaapi.get_func(ea)
    if func:
        current_ea = func.start_ea
        while current_ea < func.end_ea:
            insn = idaapi.insn_t()
            if idaapi.decode_insn(insn, current_ea):
                if insn.itype in [idaapi.NN_call, idaapi.NN_callni, idaapi.NN_callfi]:
                    target_ea = insn.Op1.addr
                    target_func = idaapi.get_func(target_ea)
                    if target_func:
                        recursive_decompile(target_func.start_ea, depth - 1, visited)
            current_ea = idc.next_head(current_ea, func.end_ea)

    # --- Process via Pseudocode ---
    if ida_hexrays.init_hexrays_plugin():
        try:
            cfunc = ida_hexrays.decompile(ea)
            if cfunc:
                for stmt in cfunc.get_pseudocode():
                    if hasattr(stmt, 'op') and stmt.op == ida_hexrays.cot_call:
                        called_func = stmt.x.obj_ea
                        if called_func != idaapi.BADADDR:
                            target_func = idaapi.get_func(called_func)
                            if target_func:
                                recursive_decompile(target_func.start_ea, depth - 1, visited)
        except ida_hexrays.DecompilationFailure:
            print(f"[!] {hex(ea)}: #{func_name} decompilation failed")

    if is_root:
        # update hexrays window
        viewer = idaapi.get_current_viewer()
        vdui = idaapi.get_widget_vdui(viewer)
        if vdui:
            vdui.refresh_view(True)
            return True


class VulnChoose(idaapi.Choose):
    """
    Chooser class to display result of format string vuln scan
    """
    def __init__(self, title, items, icon, embedded=False):
        idaapi.Choose.__init__(self, title, [["Address", 20], ["Function", 30], ["Format", 30]], embedded=embedded)
        self.items = items
        self.icon = 45

    def GetItems(self):
        return self.items

    def SetItems(self, items):
        self.items = [] if items is None else items

    def OnClose(self):
        pass

    def OnGetLine(self, n):
        return self.items[n]

    def OnGetSize(self):
        return len(self.items)

    def OnSelectLine(self, n):
        idc.jumpto(int(self.items[n][0], 16))

class hotkey_action_handler_t(idaapi.action_handler_t):
    """
    Action handler for hotkey actions
    """
    def __init__(self, action):
        idaapi.action_handler_t.__init__(self)
        self.action = action

    def activate(self, ctx):
        if self.action == ACTION_COPYEA:
            ea = idc.get_screen_ea()
            if ea != idaapi.BADADDR:
                copy_to_clip("0x%X" % ea)
                print("Address 0x%X (EA) has been copied to clipboard" % ea)
        elif self.action == ACTION_COPYFO:
            ea = idc.get_screen_ea()
            if ea != idaapi.BADADDR:
                fo = idaapi.get_fileregion_offset(ea)
                if fo != idaapi.BADADDR:
                    copy_to_clip("0x%X" % fo)
                    print("Address 0x%X (FO) has been copied to clipboard" % fo)
        elif self.action == ACTION_GOTOCLIPEA:
            loc, is_named, name = parse_location(clip_text(), False)
            if loc != idaapi.BADADDR:
                if is_named:
                    print("Goto named location '%s' 0x%X" % (name, loc))
                else:
                    print("Goto location 0x%X (EA)" % loc)
                idc.jumpto(loc)
        elif self.action == ACTION_GOTOCLIPFO:
            loc, is_named, name = parse_location(clip_text(), True)
            if loc != idaapi.BADADDR:
                if is_named:
                    print("Goto named location '%s' 0x%X" % (name, loc))
                else:
                    print("Goto location 0x%X (FO)" % idaapi.get_fileregion_offset(loc))
                idc.jumpto(loc)
        elif self.action == ACTION_MAKESTR_16:
            t0, t1, view = idaapi.twinpos_t(), idaapi.twinpos_t(), idaapi.get_current_viewer()
            if idaapi.read_selection(view, t0, t1):
                start, end = t0.place(view).toea(), t1.place(view).toea()
                length = end - start
            else:
                start = idc.get_screen_ea()
                length = 0
            if start != idaapi.BADADDR:
                if ida_bytes.create_strlit(start, length, idc.STRTYPE_C_16):
                    print("Created 16-bit string at 0x%X" % start)
        elif self.action == ACTION_DELETE_FUNC_OR_CHUNK:
            ea = idc.get_screen_ea()
            if ea != idaapi.BADADDR:
                owner = ida_funcs.get_func(ea)
                if owner:
                    chunk = ida_funcs.get_fchunk(ea)
                    if chunk:
                        if chunk.start_ea != owner.start_ea:
                            # It's a tail chunk
                            if ida_funcs.remove_func_tail(owner, chunk.start_ea):
                                print("Removed function tail chunk at 0x%X" % chunk.start_ea)
                        else:
                            # It's the main chunk (the function itself)
                            if ida_funcs.del_func(owner.start_ea):
                                print("Deleted function at 0x%X" % owner.start_ea)
        return 1

    def update(self, ctx):
        if idaapi.IDA_SDK_VERSION >= 770:
            target_attr = "widget_type"
        else:
            target_attr = "form_type"

        if idaapi.IDA_SDK_VERSION >= 900:
            try:
                dump_type = idaapi.BWN_HEXVIEW
            except:
                dump_type = idaapi.BWN_DUMP
        else:
            dump_type = idaapi.BWN_DUMP

        if ctx.__getattribute__(target_attr) in (idaapi.BWN_DISASM, dump_type):
            return idaapi.AST_ENABLE_FOR_WIDGET
        else:
            return idaapi.AST_DISABLE_FOR_WIDGET

class menu_action_handler_t(idaapi.action_handler_t):
    """
    Action handler for menu actions
    """
    def __init__(self, action):
        idaapi.action_handler_t.__init__(self)
        self.action = action

    def activate(self, ctx):
        if self.action == ACTION_TOGGLE_NO_AUTOPREFIX:
            new_val = not is_autoprefix_disabled()
            set_autoprefix_disabled(new_val)
            print("[LazyIDA] Auto class-prefix for functions is now %s for this database"
                  % ("DISABLED" if new_val else "ENABLED"))
            return 1
        if self.action in ACTION_CONVERT:
            # convert (dump as)
            t0, t1, view = idaapi.twinpos_t(), idaapi.twinpos_t(), idaapi.get_current_viewer()
            if idaapi.read_selection(view, t0, t1):
                start, end = t0.place(view).toea(), t1.place(view).toea()
                size = end - start + 1
            elif idc.get_item_size(idc.get_screen_ea()) > 1:
                start = idc.get_screen_ea()
                size = idc.get_item_size(start)
                end = start + size
            else:
                return False

            data = idc.get_bytes(start, size)
            if isinstance(data, str):  # python2 compatibility
                data = bytearray(data)
            name = idc.get_name(start, idc.GN_VISIBLE)
            if not name:
                name = "data"
            if data:
                print("\n[+] Dump 0x%X - 0x%X (%u bytes) :" % (start, end, size))
                if self.action == ACTION_CONVERT[0]:
                    # escaped string
                    output = '"%s"' % "".join("\\x%02X" % b for b in data)
                elif self.action == ACTION_CONVERT[1]:
                    # hex string
                    output = "".join("%02X" % b for b in data)
                elif self.action == ACTION_CONVERT[2]:
                    # C array
                    output = "unsigned char %s[%d] = {" % (name, size)
                    for i in range(size):
                        if i % 16 == 0:
                            output += "\n    "
                        output += "0x%02X, " % data[i]
                    output = output[:-2] + "\n};"
                elif self.action == ACTION_CONVERT[3]:
                    # C array word
                    data += b"\x00"
                    array_size = (size + 1) // 2
                    output = "unsigned short %s[%d] = {" % (name, array_size)
                    for i in range(0, size, 2):
                        if i % 16 == 0:
                            output += "\n    "
                        output += "0x%04X, " % u16(data[i:i+2])
                    output = output[:-2] + "\n};"
                elif self.action == ACTION_CONVERT[4]:
                    # C array dword
                    data += b"\x00" * 3
                    array_size = (size + 3) // 4
                    output = "unsigned int %s[%d] = {" % (name, array_size)
                    for i in range(0, size, 4):
                        if i % 32 == 0:
                            output += "\n    "
                        output += "0x%08X, " % u32(data[i:i+4])
                    output = output[:-2] + "\n};"
                elif self.action == ACTION_CONVERT[5]:
                    # C array qword
                    data += b"\x00" * 7
                    array_size = (size + 7) // 8
                    output = "unsigned long %s[%d] = {" % (name, array_size)
                    for i in range(0, size, 8):
                        if i % 32 == 0:
                            output += "\n    "
                        output += "0x%016X, " % u64(data[i:i+8])
                    output = output[:-2] + "\n};"
                elif self.action == ACTION_CONVERT[6]:
                    # python list
                    output = "[%s]" % ", ".join("0x%02X" % b for b in data)
                elif self.action == ACTION_CONVERT[7]:
                    # python list word
                    data += b"\x00"
                    output = "[%s]" % ", ".join("0x%04X" % u16(data[i:i+2]) for i in range(0, size, 2))
                elif self.action == ACTION_CONVERT[8]:
                    # python list dword
                    data += b"\x00" * 3
                    output = "[%s]" % ", ".join("0x%08X" % u32(data[i:i+4]) for i in range(0, size, 4))
                elif self.action == ACTION_CONVERT[9]:
                    # python list qword
                    data += b"\x00" * 7
                    output = "[%s]" %  ", ".join("%#018X" % u64(data[i:i+8]) for i in range(0, size, 8)).replace("0X", "0x")
                copy_to_clip(output)
                print(output)
        elif self.action == ACTION_XORDATA:
            t0, t1, view = idaapi.twinpos_t(), idaapi.twinpos_t(), idaapi.get_current_viewer()
            if idaapi.read_selection(view, t0, t1):
                start, end = t0.place(view).toea(), t1.place(view).toea()
            else:
                if idc.get_item_size(idc.get_screen_ea()) > 1:
                    start = idc.get_screen_ea()
                    end = start + idc.get_item_size(start)
                else:
                    return False

            data = idc.get_bytes(start, end - start)
            if isinstance(data, str):  # python2 compatibility
                data = bytearray(data)
            x = idaapi.ask_long(0, "Xor with...")
            if x:
                x &= 0xFF
                print("\n[+] Xor 0x%X - 0x%X (%u bytes) with 0x%02X:" % (start, end, end - start, x))
                print(repr("".join(chr(b ^ x) for b in data)))
        elif self.action == ACTION_FILLNOP:
            t0, t1, view = idaapi.twinpos_t(), idaapi.twinpos_t(), idaapi.get_current_viewer()
            if idaapi.read_selection(view, t0, t1):
                start, end = t0.place(view).toea(), t1.place(view).toea()
                size = end - start
            else:
                start = idc.get_screen_ea()
                size = idc.get_item_size(start)
                end = start + size

            if start != idaapi.BADADDR:
                ida_bytes.del_items(start, ida_bytes.DELIT_SIMPLE, size)
                idaapi.patch_bytes(start, b"\x90" * size)
                for i in range(size):
                    ida_ua.create_insn(start + i)
                print("\n[+] Fill 0x%X - 0x%X (%u bytes) with NOPs" % (start, end, size))
        elif self.action == ACTION_SCANVUL:
            print("\n[+] Finding Format String Vulnerability...")
            found = []
            for addr in idautils.Functions():
                name = idc.get_func_name(addr)
                if "printf" in name and "v" not in name and idc.get_segm_name(addr) in (".text", ".plt", ".idata", ".plt.got"):
                    xrefs = idautils.CodeRefsTo(addr, False)
                    for xref in xrefs:
                        vul = self.check_fmt_function(name, xref)
                        if vul:
                            found.append(vul)
            if found:
                print("[!] Done! %d possible vulnerabilities found." % len(found))
                ch = VulnChoose("Vulnerability", found, None, False)
                ch.Show()
            else:
                print("[-] No format string vulnerabilities found.")
        else:
            return 0

        return 1

    def update(self, ctx):
        return idaapi.AST_ENABLE_ALWAYS

    @staticmethod
    def check_fmt_function(name, addr):
        """
        Check if the format string argument is not valid
        """
        function_head = idc.get_func_attr(addr, idc.FUNCATTR_START)

        while True:
            addr = idc.prev_head(addr)
            op = idc.print_insn_mnem(addr).lower()
            dst = idc.print_operand(addr, 0)

            if op in ("ret", "retn", "jmp", "b") or addr < function_head:
                return

            c = idc.get_cmt(addr, 0)
            if c and c.lower() == "format":
                break
            elif name.endswith(("snprintf_chk",)):
                if op in ("mov", "lea") and dst.endswith(("r8", "r8d", "[esp+10h]")):
                    break
            elif name.endswith(("sprintf_chk",)):
                if op in ("mov", "lea") and (dst.endswith(("rcx", "[esp+0Ch]", "R3")) or
                                             dst.endswith("ecx") and BITS == 64):
                    break
            elif name.endswith(("snprintf", "fnprintf")):
                if op in ("mov", "lea") and (dst.endswith(("rdx", "[esp+8]", "R2")) or
                                             dst.endswith("edx") and BITS == 64):
                    break
            elif name.endswith(("sprintf", "fprintf", "dprintf", "printf_chk")):
                if op in ("mov", "lea") and (dst.endswith(("rsi", "[esp+4]", "R1")) or
                                             dst.endswith("esi") and BITS == 64):
                    break
            elif name.endswith("printf"):
                if op in ("mov", "lea") and (dst.endswith(("rdi", "[esp]", "R0")) or
                                             dst.endswith("edi") and BITS == 64):
                    break

        # format arg found, check its type and value
        # get last oprend
        op_index = idc.generate_disasm_line(addr, 0).count(",")
        op_type = idc.get_operand_type(addr, op_index)
        opnd = idc.print_operand(addr, op_index)

        if op_type == idc.o_reg:
            # format is in register, try to track back and get the source
            _addr = addr
            while True:
                _addr = idc.prev_head(_addr)
                _op = idc.print_insn_mnem(_addr).lower()
                if _op in ("ret", "retn", "jmp", "b") or _addr < function_head:
                    break
                elif _op in ("mov", "lea", "ldr") and idc.print_operand(_addr, 0) == opnd:
                    op_type = idc.get_operand_type(_addr, 1)
                    opnd = idc.print_operand(_addr, 1)
                    addr = _addr
                    break

        if op_type == idc.o_imm or op_type == idc.o_mem:
            # format is a memory address, check if it's in writable segment
            op_addr = idc.get_operand_value(addr, op_index)
            seg = idaapi.getseg(op_addr)
            if seg:
                if not seg.perm & idaapi.SEGPERM_WRITE:
                    # format is in read-only segment
                    return

        print("0x%X: Possible Vulnerability: %s, format = %s" % (addr, name, opnd))
        return ["0x%X" % addr, name, opnd]

def get_callee_ea_at_item(vu):
    """Return the function EA denoted by the item under the cursor in pseudocode, or BADADDR."""
    item = vu.item
    if item.citype == idaapi.VDI_FUNC:
        return vu.cfunc.entry_ea
    if item.citype == idaapi.VDI_EXPR and item.e.is_expr():
        e = item.e
        if e.op == ida_hexrays.cot_call:
            e = e.x
        while e.op in (ida_hexrays.cot_cast, ida_hexrays.cot_ref):
            e = e.x
        if e.op == ida_hexrays.cot_obj and e.obj_ea != idaapi.BADADDR:
            f = idaapi.get_func(e.obj_ea)
            if f:
                return f.start_ea
            if idc.is_code(idc.get_full_flags(e.obj_ea)):
                return e.obj_ea
    return idaapi.BADADDR


class _CallArgsCollector(ida_hexrays.ctree_visitor_t):
    def __init__(self, callee_ea):
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
        self.callee_ea = callee_ea
        self.found = {}  # call insn ea -> "(a, b, c)"

    def visit_expr(self, e):
        if e.op == ida_hexrays.cot_call:
            fn = e.x
            while fn.op in (ida_hexrays.cot_cast, ida_hexrays.cot_ref):
                fn = fn.x
            if fn.op == ida_hexrays.cot_obj and fn.obj_ea == self.callee_ea and e.ea != idaapi.BADADDR:
                args = []
                for a in e.a:
                    args.append(idaapi.tag_remove(a.print1(None)).strip())
                self.found.setdefault(e.ea, "(%s)" % ", ".join(args))
        return 0


def annotate_all_calls(callee_ea):
    """Add non-repeatable disassembly comments with call arguments at every call site of callee_ea."""
    callers = set()
    for xref in idautils.CodeRefsTo(callee_ea, False):
        f = idaapi.get_func(xref)
        if f:
            callers.add(f.start_ea)

    count = 0
    for caller_ea in sorted(callers):
        try:
            cfunc = ida_hexrays.decompile(caller_ea)
        except ida_hexrays.DecompilationFailure:
            cfunc = None
        if not cfunc:
            print("[LazyIDA] failed to decompile 0x%X, skipped" % caller_ea)
            continue
        collector = _CallArgsCollector(callee_ea)
        collector.apply_to_exprs(cfunc.body, None)
        for ea, text in collector.found.items():
            old = idc.get_cmt(ea, False)
            if old == text:
                continue
            if old and not old.startswith("("):
                text = old + " " + text  # keep user's own comment
            idc.set_cmt(ea, text, False)
            count += 1
    print("[LazyIDA] annotated %d call site(s) of %s" % (count, idc.get_name(callee_ea)))


class hexrays_action_handler_t(idaapi.action_handler_t):
    """
    Action handler for hexrays actions
    """
    def __init__(self, action):
        idaapi.action_handler_t.__init__(self)
        self.action = action
        self.ret_type = {}

    def activate(self, ctx):
        if self.action == ACTION_HX_REMOVERETTYPE:
            vdui = idaapi.get_widget_vdui(ctx.widget)
            self.remove_rettype(vdui)
            vdui.refresh_ctext()
        elif self.action == ACTION_HX_COPYEA:
            ea = idaapi.get_screen_ea()
            if ea != idaapi.BADADDR:
                copy_to_clip("0x%X" % ea)
                print("Address 0x%X (EA) has been copied to clipboard" % ea)
        elif self.action == ACTION_HX_COPYFO:
            ea = idaapi.get_screen_ea()
            if ea != idaapi.BADADDR:
                fo = idaapi.get_fileregion_offset(ea)
                if fo != idaapi.BADADDR:
                    copy_to_clip("0x%X" % fo)
                    print("Address 0x%X (FO) has been copied to clipboard" % fo)
        elif self.action == ACTION_HX_COPYNAME:
            highlight = idaapi.get_highlight(idaapi.get_current_viewer())
            name = highlight[0] if highlight else None
            if name:
                copy_to_clip(name)
                print("'%s' has been copied to clipboard" % name)
        elif self.action == ACTION_HX_GOTOCLIPEA:
            loc, is_named, name = parse_location(clip_text(), False)
            if loc != idaapi.BADADDR:
                if is_named:
                    print("Goto named location '%s' 0x%X" % (name, loc))
                else:
                    print("Goto location 0x%X (EA)" % loc)
                idc.jumpto(loc)
        elif self.action == ACTION_HX_GOTOCLIPFO:
            loc, is_named, name = parse_location(clip_text(), True)
            if loc != idaapi.BADADDR:
                if is_named:
                    print("Goto named location '%s' 0x%X" % (name, loc))
                else:
                    print("Goto location 0x%X (FO)" % idaapi.get_fileregion_offset(loc))
                idc.jumpto(loc)
        elif self.action == ACTION_HX_SETPREFIX:
            vdui = idaapi.get_widget_vdui(ctx.widget)
            self.set_prefix(vdui)
            vdui.refresh_ctext()
        elif self.action == ACTION_HX_SETPARENTPREFIX:
            vdui = idaapi.get_widget_vdui(ctx.widget)
            self.set_parent_prefix(vdui)
            vdui.refresh_ctext()
        elif self.action == ACTION_HX_RENAMEFUNC:
            vdui = idaapi.get_widget_vdui(ctx.widget)
            self.rename_func(vdui)
        elif self.action == ACTION_HX_AUTO_FIX_FUNC:
            vdui = idaapi.get_widget_vdui(ctx.widget)
            self.auto_fix_func(vdui)
        elif self.action == ACTION_HX_ANNOTATE_CALLS:
            vdui = idaapi.get_widget_vdui(ctx.widget)
            callee = get_callee_ea_at_item(vdui)
            if callee != idaapi.BADADDR:
                annotate_all_calls(callee)
        else:
            return 0

        return 1

    def update(self, ctx):
        vdui = idaapi.get_widget_vdui(ctx.widget)
        return idaapi.AST_ENABLE_FOR_WIDGET if vdui else idaapi.AST_DISABLE_FOR_WIDGET

    def remove_rettype(self, vu):
        if vu.item.citype == idaapi.VDI_FUNC:
            # current function
            ea = vu.cfunc.entry_ea
            old_func_type = idaapi.tinfo_t()
            if not vu.cfunc.get_func_type(old_func_type):
                return False
        elif vu.item.citype == idaapi.VDI_EXPR and vu.item.e.is_expr() and vu.item.e.type.is_funcptr():
            # call xxx
            ea = vu.item.get_ea()
            old_func_type = idaapi.tinfo_t()

            func = idaapi.get_func(ea)
            if func:
                try:
                    cfunc = idaapi.decompile(func)
                except idaapi.DecompilationFailure:
                    return False

                if not cfunc.get_func_type(old_func_type):
                    return False
            else:
                return False
        else:
            return False

        fi = idaapi.func_type_data_t()
        if ea != idaapi.BADADDR and old_func_type.get_func_details(fi):
            # Return type is already void
            if fi.rettype.is_decl_void():
                # Restore ret type
                if ea not in self.ret_type:
                    return True
                ret = self.ret_type[ea]
            else:
                # Save ret type and change it to void
                self.ret_type[ea] = fi.rettype
                ret = idaapi.BT_VOID

            # Create new function info with new rettype
            fi.rettype = idaapi.tinfo_t(ret)

            # Create new function type with function info
            new_func_type = idaapi.tinfo_t()
            new_func_type.create_func(fi)

            # Apply new function type
            if idaapi.apply_tinfo(ea, new_func_type, idaapi.TINFO_DEFINITE):
                return vu.refresh_view(True)

        return False

    # copy current function prefix to a called one
    def set_prefix(self, vu):
        cur_func_name = ida_funcs.get_func_name(vu.cfunc.entry_ea)
        if not '::' in cur_func_name:
            print(f"[?] current function {cur_func_name} has no prefix")
            return False
        prefix = '::'.join(cur_func_name.split('::')[:-1])
        if vu.item.citype == idaapi.VDI_EXPR and vu.item.e.is_expr() and vu.item.e.type.is_funcptr():
            # call xxx
            ea = vu.item.get_ea()

            func = idaapi.get_func(ea)
            if func:
                old_name = ida_funcs.get_func_name(ea)
                new_name = prefix + '::' + old_name.split('::')[-1]
                try_set_first_arg_type(ea, get_func_this_type(vu.cfunc))
                return idaapi.set_name(ea, new_name, idaapi.SN_FORCE)

    # copy called function prefix to the callee
    def set_parent_prefix(self, vu):
        if vu.item.citype == idaapi.VDI_EXPR and vu.item.e.is_expr() and vu.item.e.type.is_funcptr():
            # call xxx
            ea = vu.item.get_ea()

            func = idaapi.get_func(ea)
            if func:
                cur_func_name = ida_funcs.get_func_name(ea)
                if not '::' in cur_func_name:
                    print(f"[?] called function {cur_func_name} has no prefix")
                    return False

                prefix = '::'.join(cur_func_name.split('::')[:-1])
                old_name = ida_funcs.get_func_name(vu.cfunc.entry_ea)
                new_name = prefix + '::' + old_name.split('::')[-1]
                try_set_first_arg_type(vu.cfunc.entry_ea, get_func_this_type(func))
                if idaapi.set_name(vu.cfunc.entry_ea, new_name, idaapi.SN_FORCE):
                    vu.refresh_view(True)
                    return True

    # rename current function based on highlighted word
    def rename_func(self, vu):
        w = ida_kernwin.get_current_widget()
        hl = idaapi.get_highlight(idaapi.get_current_viewer())
        if not hl:
            print("[?] no word at cursor")
            return

        hlword = hl[0]
        if hlword.startswith(">"): # "->MarkDownloadedItemAsUnused" - captures extra ">"
            hlword = hlword[1:]

        new_name = None
        a = replace_nonprintables_with_space(vu.item.e.print1(None)).split(' ')
        for word in a:
            if hlword in word:
                word = word.split("\n")[0]
                word = word.split('(')[0]
                new_name = word.strip("().!:\"'").replace(".", "::")

        if not new_name:
            print(f"[?] failed to find '{hlword}' in {a}")
            return

        if new_name.startswith("%s::"):
            new_name = new_name[3:]

        if not '::' in new_name:
            # partial rename
            cur_func_name = ida_funcs.get_func_name(vu.cfunc.entry_ea)
            if '::' in cur_func_name:
                prefix = '::'.join(cur_func_name.split('::')[:-1])
                new_name = prefix + '::' + new_name

        new_type = '::'.join(new_name.split('::')[:-1]) + '*'
        if new_type != '*':
            try_set_first_arg_type(vu.cfunc.entry_ea, new_type)
            idaapi.set_name(vu.cfunc.entry_ea, new_name, idaapi.SN_FORCE)
            vu.refresh_view(True)

    def _try_detect_constructor(self, vu, func_name):
        """Try to detect if a function is a constructor by checking if first statement assigns vftable.
        
        Args:
            vu: vdui_t object
            func_name: Current function name
            
        Returns:
            tuple: (success: bool, new_name: str or None)
        """
        if not func_name.startswith("sub_"):
            return False, None
        
        try:
            # Decompile function and convert to string
            cfunc = ida_hexrays.decompile(vu.cfunc.entry_ea)
            if not cfunc:
                return False, None
            
            pseudocode = str(cfunc)
            
            # Check if it matches vftable assignment pattern
            import re
            match = re.search(r'=\s*&((?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Za-z_][A-Za-z0-9_]*)::`?vftable\'?', pseudocode)
            if match:
                class_name = match.group(1)
                return True, class_name + "::ctor"
        except Exception:
            pass
        
        return False, None

    def auto_fix_func(self, vu):
        recursive_decompile(vu.cfunc.entry_ea, depth=1)
        cur_func_name = ida_funcs.get_func_name(vu.cfunc.entry_ea)
        cur_func_changed = False
        need_refresh = False
        
        if '::' in cur_func_name:
            type_name = '::'.join(cur_func_name.split('::')[:-1]) + '*'
            if try_set_first_arg_type(vu.cfunc.entry_ea, type_name):
                cur_func_changed = True
                need_refresh = True
                recursive_decompile(vu.cfunc.entry_ea, depth=0)
        else:
            # Check if it's already namespaced via demangled name
            demangled = idc.get_name(vu.cfunc.entry_ea, idc.GN_DEMANGLED)
            if demangled and '::' in demangled:
                # Already namespaced (e.g. mangled name), just try to set the type if possible
                # Extract type name from demangled name if it looks like Class::Method
                # But for mangled names, it's safer to just leave it as is or try to guess the type
                pass
            else:
                # if first parameter is a pointer to structure, set the function prefix to the structure name
                # Check calling convention - only rename if thiscall or fastcall
                func_tinfo = vu.cfunc.type
                if func_tinfo.is_func():
                    func_details = ida_typeinf.func_type_data_t()
                    if func_tinfo.get_func_details(func_details):
                        cc = func_details.get_explicit_cc()
                        if cc != ida_typeinf.CM_CC_THISCALL and cc != ida_typeinf.CM_CC_FASTCALL:
                            return
                
                # Try to detect constructor by checking vftable assignment
                success, new_func_name = self._try_detect_constructor(vu, cur_func_name)
                if success and new_func_name:
                    if idaapi.set_name(vu.cfunc.entry_ea, new_func_name, idaapi.SN_FORCE | idaapi.SN_NOCHECK):
                        cur_func_changed = True
                        need_refresh = True
                        recursive_decompile(vu.cfunc.entry_ea, depth=0)
                        return
                
                this_type = get_func_this_type(vu.cfunc)
                if this_type:
                    # Extract the type name from the tinfo_t (pointed object's name)
                    pointed_obj = this_type.get_pointed_object()
                    if pointed_obj.is_struct():
                        type_name = pointed_obj.get_type_name()
                        if type_name and not is_autoprefix_disabled():
                            new_func_name = type_name + "::" + cur_func_name
                            if idaapi.set_name(vu.cfunc.entry_ea, new_func_name, idaapi.SN_FORCE | idaapi.SN_NOCHECK):
                                cur_func_changed = True
                                need_refresh = True
                                recursive_decompile(vu.cfunc.entry_ea, depth=0)
        
        # After all operations, check if both prefix and this-type are known
        cur_func_name = ida_funcs.get_func_name(vu.cfunc.entry_ea)
        if '::' in cur_func_name:
            # Get this-type
            this_type = get_func_this_type(vu.cfunc)
            if this_type:
                # Convert tinfo_t to string representation (type name with *)
                pointed_obj = this_type.get_pointed_object()
                if pointed_obj.is_struct():
                    type_name = pointed_obj.get_type_name()
                    if type_name:
                        this_type_str = type_name + "*"
                        # Both prefix and this-type are known, enumerate called functions
                        self._auto_fix_called_functions(vu.cfunc.entry_ea, cur_func_name, this_type_str)

        if need_refresh:
            vu.refresh_view(True)

    def _auto_fix_called_functions(self, caller_ea, caller_name, caller_this_type):
        """Auto-fix called functions that have only one xref from the caller.
        
        Args:
            caller_ea: EA of the calling function
            caller_name: Name of the calling function (with prefix)
            caller_this_type: This-type string of the calling function
        """
        try:
            # Decompile to get all calls
            cfunc = ida_hexrays.decompile(caller_ea)
            if not cfunc:
                return
            
            # Get caller's this variable (first argument) and its index
            caller_this_var = None
            caller_this_idx = None
            caller_func_details = ida_typeinf.func_type_data_t()
            if cfunc.type.get_func_details(caller_func_details) and len(caller_func_details) > 0:
                # Get the first argument's name (should be "this")
                caller_this_var_name = caller_func_details[0].name
                # Find the lvar_t for "this" in the function and get its index
                for idx, lvar in enumerate(cfunc.lvars):
                    if lvar.name == caller_this_var_name or lvar.name == "this":
                        caller_this_var = lvar
                        caller_this_idx = idx
                        break
            
            # Enumerate all called functions with their first arguments
            # Map: called_ea -> set of first arguments passed
            called_funcs_with_args = {}
            
            # Visitor to collect all function calls and their first arguments
            class CallCollector(ida_hexrays.ctree_visitor_t):
                def __init__(self, caller_this_idx):
                    ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
                    self.calls = {}  # called_ea -> set of first args (variable indices)
                    self.caller_this_idx = caller_this_idx
                
                def visit_expr(self, e):
                    if e.op == ida_hexrays.cot_call:
                        if hasattr(e, 'x') and e.x:
                            # Get the called function EA
                            if hasattr(e.x, 'obj_ea'):
                                called_ea = e.x.obj_ea
                                if called_ea != idaapi.BADADDR:
                                    called_func = idaapi.get_func(called_ea)
                                    if called_func:
                                        called_ea = called_func.start_ea
                                        
                                        # Get the first argument being passed
                                        first_arg = None
                                        if hasattr(e, 'a') and e.a:
                                            # e.a is the arguments list
                                            if e.a.size() > 0:
                                                first_arg_expr = e.a[0]
                                                # Check if it's a variable reference
                                                if first_arg_expr.op == ida_hexrays.cot_var:
                                                    first_arg = first_arg_expr.v.idx
                                        
                                        if called_ea not in self.calls:
                                            self.calls[called_ea] = set()
                                        if first_arg is not None:
                                            self.calls[called_ea].add(first_arg)
                    return 0
            
            collector = CallCollector(caller_this_idx)
            collector.apply_to_exprs(cfunc.body, None)
            called_funcs_with_args = collector.calls
            
            # Process each called function
            for called_ea, first_args_passed in called_funcs_with_args.items():
                # Check if ALL xrefs to this function are from the current function
                xrefs = list(idautils.CodeRefsTo(called_ea, False))
                if len(xrefs) > 0:
                    # Check if all xrefs are from the current function
                    all_from_caller = True
                    for xref_ea in xrefs:
                        xref_func = idaapi.get_func(xref_ea)
                        if not xref_func or xref_func.start_ea != caller_ea:
                            all_from_caller = False
                            break
                    
                    if all_from_caller:
                        # Check if the first argument passed is the caller's this
                        # We need to check if all calls pass the caller's this as first arg
                        if caller_this_idx is not None:
                            # Check if all first arguments passed match caller's this
                            if len(first_args_passed) == 1 and caller_this_idx in first_args_passed:
                                # All calls pass caller's this as first argument
                                self._try_auto_fix_function(called_ea, caller_name, caller_this_type)
        
        except Exception as e:
            print(f"[!] Error in _auto_fix_called_functions: {e}")
            import traceback
            traceback.print_exc()

    def _try_auto_fix_function(self, func_ea, caller_name, caller_this_type):
        """Try to auto-fix a function by setting its prefix and this-type.
        
        Args:
            func_ea: EA of the function to fix
            caller_name: Name of the calling function (with prefix)
            caller_this_type: This-type string of the calling function
        """
        try:
            func_name = ida_funcs.get_func_name(func_ea)
            changed = False
            
            # Decompile the function
            cfunc = ida_hexrays.decompile(func_ea)
            if not cfunc:
                return
            
            # Check calling convention - only rename if thiscall or fastcall
            func_tinfo = cfunc.type
            if func_tinfo.is_func():
                func_details = ida_typeinf.func_type_data_t()
                if func_tinfo.get_func_details(func_details):
                    cc = func_details.get_explicit_cc()
                    if cc != ida_typeinf.CM_CC_THISCALL and cc != ida_typeinf.CM_CC_FASTCALL:
                        return
            
            # Extract prefix from caller
            if '::' in caller_name:
                prefix = '::'.join(caller_name.split('::')[:-1])
            else:
                return
            
            # Check if function already has prefix or is mangled
            demangled = idc.get_name(func_ea, idc.GN_DEMANGLED)
            if '::' not in func_name and not (demangled and '::' in demangled) and not is_autoprefix_disabled():
                # Set function prefix
                func_name_only = func_name.split('::')[-1] if '::' in func_name else func_name
                new_func_name = prefix + "::" + func_name_only
                if idaapi.set_name(func_ea, new_func_name, idaapi.SN_FORCE):
                    changed = True
                    func_name = new_func_name
            
            # Set this-type
            if caller_this_type:
                type_name = caller_this_type.rstrip('*') + '*' if not caller_this_type.endswith('*') else caller_this_type
                if try_set_first_arg_type(func_ea, type_name):
                    changed = True
            
            if changed:
                recursive_decompile(func_ea, depth=1)
                print(f"[+] Auto-fixed called function: {func_name}")
        
        except Exception as e:
            print(f"[!] Error auto-fixing function at {func_ea:#x}: {e}")


class UI_Hook(idaapi.UI_Hooks):
    def __init__(self):
        idaapi.UI_Hooks.__init__(self)

    def ready_to_run(self):
        if not attach_toggle_menu():
            print("[LazyIDA] could not attach toggle to a menu; use Ctrl+3 (action list) -> %s" % ACTION_TOGGLE_NO_AUTOPREFIX)

    def current_widget_changed(self, widget, prev_widget):
        """Auto-select the last part (after '::') in rename dialog when it contains '::'."""
        try:
            widget_title = ida_kernwin.get_widget_title(widget)
            if widget_title != "Rename address":
                return
            
            # Convert IDA widget to Qt widget
            qt_widget = ida_kernwin.PluginForm.TWidgetToPyQtWidget(widget)
            if not qt_widget:
                return
            
            # Find QComboBox in the widget
            for child in qt_widget.children():
                if isinstance(child, QComboBox):
                    current_text = child.currentText()
                    if "::" not in current_text:
                        continue
                    parts = current_text.split("::")
                    last_part = parts[-1]
                    start_pos = current_text.find(last_part)
                    end_pos = start_pos + len(last_part)
                    # Set the text selection to the last part
                    line_edit = child.lineEdit()
                    if line_edit:
                        line_edit.setSelection(start_pos, end_pos)
        except Exception:
            # Silently ignore errors (widget might not be ready yet)
            pass

    def finish_populating_widget_popup(self, form, popup):
        form_type = idaapi.get_widget_type(form)

        if idaapi.IDA_SDK_VERSION >= 900:
            try:
                dump_type = idaapi.BWN_HEXVIEW
            except:
                dump_type = idaapi.BWN_DUMP
        else:
            dump_type = idaapi.BWN_DUMP

        if form_type == idaapi.BWN_DISASM or form_type == dump_type:
            t0, t1, view = idaapi.twinpos_t(), idaapi.twinpos_t(), idaapi.get_current_viewer()
            if idaapi.read_selection(view, t0, t1) or idc.get_item_size(idc.get_screen_ea()) > 1:
                idaapi.attach_action_to_popup(form, popup, ACTION_XORDATA, None)
                idaapi.attach_action_to_popup(form, popup, ACTION_FILLNOP, None)
                idaapi.attach_action_to_popup(form, popup, ACTION_MAKESTR_16, None)
                for action in ACTION_CONVERT:
                    idaapi.attach_action_to_popup(form, popup, action, "Dump/")

        if form_type == idaapi.BWN_DISASM and (ARCH, BITS) in [(idaapi.PLFM_386, 32),
                                                               (idaapi.PLFM_386, 64),
                                                               (idaapi.PLFM_ARM, 32),]:
            idaapi.attach_action_to_popup(form, popup, ACTION_SCANVUL, None)


# ---- lvar prefix from struct comment: "/// prefix: str" -------------------
_LVAR_PREFIX_RE = re.compile(r"^\s*(?:///)?\s*prefix\s*:\s*([A-Za-z_][A-Za-z0-9_]*)\s*$", re.M)
_LVAR_DEFAULT_RE = re.compile(r"^v(\d+)$")
_lvar_prefix_cache = {}  # type name -> prefix or None


def _clear_lvar_prefix_cache():
    _lvar_prefix_cache.clear()


def _type_prefix(tif):
    """Return the lvar prefix declared in the comment of the (stripped) struct type, or None."""
    t = tif
    for _ in range(4):  # strip pointers/arrays/refs/typedefs
        if t.is_ptr_or_array():
            t = t.get_pointed_object() if t.is_ptr() else t.get_array_element()
        elif t.is_typeref():
            t = t.get_final_type() if hasattr(t, "get_final_type") else t
            break
        else:
            break
    if not (t.is_struct() or t.is_union()):
        return None
    name = t.get_type_name() or tif.get_type_name()
    if not name:
        return None
    if name in _lvar_prefix_cache:
        return _lvar_prefix_cache[name]
    prefix = None
    try:
        cmt = t.get_type_cmt()
        if isinstance(cmt, tuple):
            cmt = cmt[-1]
        if cmt:
            m = _LVAR_PREFIX_RE.search(cmt)
            if m:
                prefix = m.group(1)
    except Exception:
        pass
    _lvar_prefix_cache[name] = prefix
    return prefix


def rename_default_lvars(cfunc):
    """Rename auto-named vNNN lvars to <prefix>NNN (in memory only, so they stay 'auto-generated')."""
    try:
        lvars = cfunc.get_lvars()
        used = set(lv.name for lv in lvars)
        for lv in lvars:
            if lv.has_user_name:
                continue
            m = _LVAR_DEFAULT_RE.match(lv.name)
            if not m:
                continue
            prefix = _type_prefix(lv.type())
            if not prefix:
                continue
            new = prefix + m.group(1)
            if new in used:
                continue
            lv.name = new
            used.add(new)
    except Exception as e:
        print("[LazyIDA] lvar prefix rename failed: %s" % e)


class HexRays_Hook(object):
    def callback(self, event, *args):
        if event == idaapi.hxe_maturity:
            cfunc, new_maturity = args
            if new_maturity == idaapi.CMAT_FINAL:
                rename_default_lvars(cfunc)
        elif event == idaapi.hxe_populating_popup:
            form, phandle, vu = args
            if vu.item.citype == idaapi.VDI_FUNC or (vu.item.citype == idaapi.VDI_EXPR and vu.item.e.is_expr() and vu.item.e.type.is_funcptr()):
                idaapi.attach_action_to_popup(form, phandle, ACTION_HX_REMOVERETTYPE, None)
            if get_callee_ea_at_item(vu) != idaapi.BADADDR:
                idaapi.attach_action_to_popup(form, phandle, ACTION_HX_ANNOTATE_CALLS, None)
        elif event == idaapi.hxe_double_click:
            vu, shift_state = args
            # auto jump to target if clicked item is xxx->func();
            if vu.item.citype == idaapi.VDI_EXPR and vu.item.e.is_expr():
                expr = idaapi.tag_remove(vu.item.e.print1(None))
                if "->" in expr:
                    # find target function
                    name = expr.split("->")[-1]
                    addr = idc.get_name_ea_simple(name)
                    if addr == idaapi.BADADDR:
                        # try class::function
                        e = vu.item.e
                        while e.x:
                            e = e.x
                        addr = idc.get_name_ea_simple("%s::%s" % (str(e.type).split()[0], name))

                    if addr != idaapi.BADADDR:
                        idc.jumpto(addr)
                        return 1
        return 0


class IDB_Hook(ida_idp.IDB_Hooks):
    def __init__(self):
        ida_idp.IDB_Hooks.__init__(self)
    
    def ti_changed(self, ea, type, fnames):
        _clear_lvar_prefix_cache()
        return 0

    def local_types_changed(self, ltc, ordinal, name):
        _clear_lvar_prefix_cache()
        return 0

    def renamed(self, ea, new_name, is_local_name, old_name):
        """Called when a name is renamed in IDA.
        
        Args:
            ea: Effective address of the renamed item
            new_name: The new name
            is_local_name: Whether it's a local name
            old_name: The old name
        """
        # Skip if initial autoanalysis is still running
        if not ida_auto.auto_is_ok():
            return 0

        # Check if this is a function rename
        if not ida_funcs.get_func(ea):
            return 0
        
        # Check if a "::" prefix was added (old_name didn't have it, new_name does)
        if "::" not in old_name and "::" in new_name:
            # Extract class name from prefix
            prefix = "::".join(new_name.split("::")[:-1])
            if prefix:
                # Call try_set_first_arg_type with the class name
                try_set_first_arg_type(ea, prefix + '*')
        
        return 0
    
    def ti_changed(self, ea, typeinf, fnames):
        """Called when type information changes.
        
        Args:
            ea: Effective address
            typeinf: Type information
            fnames: Field names
        """
        # Skip if initial autoanalysis is still running
        if not ida_auto.auto_is_ok():
            return 0

        # Check if this is a function
        func = ida_funcs.get_func(ea)
        if not func:
            return 0
        
        # Get current function name
        func_name = ida_funcs.get_func_name(ea)

        # ??
        if not func_name:
            return 0
        
        # Skip if function already has "::" prefix
        if "::" in func_name:
            return 0
        
        # Skip if the name is mangled (it already contains the class name)
        # We check this by seeing if the demangled name contains '::'
        demangled = idc.get_name(ea, idc.GN_DEMANGLED)
        if demangled and "::" in demangled:
            return 0
        
        # Get function type information by decompiling
        cfunc = ida_hexrays.decompile(ea)
        if not cfunc:
            return 0
        
        # Get the current function type
        func_tinfo = cfunc.type
        if not func_tinfo.is_func():
            return 0
        
        # Get function details
        func_details = ida_typeinf.func_type_data_t()
        if not func_tinfo.get_func_details(func_details):
            return 0
        
        # Check calling convention - only rename if thiscall or fastcall
        cc = func_details.get_explicit_cc()
        if cc != ida_typeinf.CM_CC_THISCALL and cc != ida_typeinf.CM_CC_FASTCALL:
            return 0
        
        # Check if we have at least one argument
        if len(func_details) == 0:
            return 0
        
        # Check if first argument is a struct pointer
        first_arg_type = func_details[0].type
        if not first_arg_type.is_ptr():
            return 0
        
        pointed_type = first_arg_type.get_pointed_object()
        if not pointed_type.is_struct():
            return 0
        
        # Get struct name
        struct_name = pointed_type.get_type_name()
        if not struct_name:
            return 0
        
        # Per-database flag: do not auto-add class prefix
        if is_autoprefix_disabled():
            return 0

        # Add prefix to function name
        new_func_name = struct_name + "::" + func_name
        idaapi.set_name(ea, new_func_name, idaapi.SN_FORCE)
        
        return 0
    
    def lt_udm_changed(self, udt_name, tid, old, new):
        """Called when a UDT (struct) member type is changed.
        
        Args:
            udt_name: Name of the UDT/struct
            tid: Type ID
            old: Old udm_t (user defined member)
            new: New udm_t (user defined member)
        """
        try:
            # Get member name from the new udm
            member_name = new.name
            
            # Check if member name is field_XXX
            if not member_name or not member_name.startswith("field_"):
                return 0
            
            # Get the member type from the new udm
            member_type = new.type
            if not member_type:
                return 0
            
            type_name = member_type.get_type_name()
            
            if type_name:
                # Get the struct tinfo to rename the member
                struct_tif = ida_typeinf.tinfo_t(name=udt_name)
                if not struct_tif.is_udt():
                    return 0
                
                # Find the member index by offset
                member_offset = new.offset
                member_idx, udm = struct_tif.get_udm_by_offset(member_offset)
                if member_idx == -1:
                    return 0
                
                # Check if type is std::string or std::wstring
                if "std::string" in type_name and "wstring" not in type_name:
                    # Rename field_XXX to str_XXX
                    suffix = member_name[6:]  # Remove "field_" prefix
                    new_name = "str_" + suffix
                    struct_tif.rename_udm(member_idx, new_name)
                    return 0
                elif "std::wstring" in type_name:
                    # Rename field_XXX to wstr_XXX
                    suffix = member_name[6:]  # Remove "field_" prefix
                    new_name = "wstr_" + suffix
                    struct_tif.rename_udm(member_idx, new_name)
                    return 0
        except Exception:
            pass
        
        return 0

class LazyIDA_t(idaapi.plugin_t):
    flags = idaapi.PLUGIN_HIDE
    comment = "LazyIDA"
    help = ""
    wanted_name = "LazyIDA"
    wanted_hotkey = ""

    def __init__(self):
        idaapi.plugin_t.__init__(self)
        self.original_msg = None
        self.original_stdout_write = None
        self.original_idaapi_msg = None

    def init(self):
        self.hexrays_inited = False
        self.registered_actions = []
        self.registered_hx_actions = []
        
        # Filter out "restored pseudocode from idb" messages
        self._install_message_filter()

        global ARCH
        global BITS
        ARCH = idaapi.ph_get_id()

        if idaapi.IDA_SDK_VERSION >= 900:
            if idaapi.inf_is_64bit():
                BITS = 64
            elif idaapi.inf_is_32bit_exactly():
                BITS = 32
            elif idaapi.inf_is_16bit():
                BITS = 16
            else:
                raise ValueError
        else:
            info = idaapi.get_inf_structure()
            if info.is_64bit():
                BITS = 64
            elif info.is_32bit():
                BITS = 32
            else:
                BITS = 16

        print(f"LazyIDA ({PLUGIN_VERSION}) plugin has been loaded.")

        # Register menu actions
        menu_actions = (
            idaapi.action_desc_t(ACTION_CONVERT[0], "Dump as string", menu_action_handler_t(ACTION_CONVERT[0]), None, None, 80),
            idaapi.action_desc_t(ACTION_CONVERT[1], "Dump as hex string", menu_action_handler_t(ACTION_CONVERT[1]), None, None, 8),
            idaapi.action_desc_t(ACTION_CONVERT[2], "Dump as C/C++ array (BYTE)", menu_action_handler_t(ACTION_CONVERT[2]), None, None, 38),
            idaapi.action_desc_t(ACTION_CONVERT[3], "Dump as C/C++ array (WORD)", menu_action_handler_t(ACTION_CONVERT[3]), None, None, 38),
            idaapi.action_desc_t(ACTION_CONVERT[4], "Dump as C/C++ array (DWORD)", menu_action_handler_t(ACTION_CONVERT[4]), None, None, 38),
            idaapi.action_desc_t(ACTION_CONVERT[5], "Dump as C/C++ array (QWORD)", menu_action_handler_t(ACTION_CONVERT[5]), None, None, 38),
            idaapi.action_desc_t(ACTION_CONVERT[6], "Dump as python list (BYTE)", menu_action_handler_t(ACTION_CONVERT[6]), None, None, 201),
            idaapi.action_desc_t(ACTION_CONVERT[7], "Dump as python list (WORD)", menu_action_handler_t(ACTION_CONVERT[7]), None, None, 201),
            idaapi.action_desc_t(ACTION_CONVERT[8], "Dump as python list (DWORD)", menu_action_handler_t(ACTION_CONVERT[8]), None, None, 201),
            idaapi.action_desc_t(ACTION_CONVERT[9], "Dump as python list (QWORD)", menu_action_handler_t(ACTION_CONVERT[9]), None, None, 201),
            idaapi.action_desc_t(ACTION_XORDATA, "Get xored data", menu_action_handler_t(ACTION_XORDATA), None, None, 9),
            idaapi.action_desc_t(ACTION_FILLNOP, "Fill with NOPs", menu_action_handler_t(ACTION_FILLNOP), "z", None, 9),
            idaapi.action_desc_t(ACTION_SCANVUL, "Scan format string vulnerabilities", menu_action_handler_t(ACTION_SCANVUL), None, None, 160),
        )
        for action in menu_actions:
            idaapi.register_action(action)
            self.registered_actions.append(action.name)

        # Per-database toggle: Edit > Plugins > LazyIDA: toggle auto class-prefix
        toggle = idaapi.action_desc_t(ACTION_TOGGLE_NO_AUTOPREFIX,
                                      "LazyIDA: toggle auto class-prefix (per-IDB)",
                                      menu_action_handler_t(ACTION_TOGGLE_NO_AUTOPREFIX),
                                      None, "Enable/disable adding Class:: prefix from first argument", 0)
        idaapi.register_action(toggle)
        self.registered_actions.append(ACTION_TOGGLE_NO_AUTOPREFIX)
        attach_toggle_menu()

        # Register hotkey actions
        hotkey_actions = (
            idaapi.action_desc_t(ACTION_COPYEA, "Copy EA", hotkey_action_handler_t(ACTION_COPYEA), "w", "Copy current EA", 0),
            idaapi.action_desc_t(ACTION_COPYFO, "Copy FO", hotkey_action_handler_t(ACTION_COPYFO), "Shift-W", "Copy current FO", 0),
            idaapi.action_desc_t(ACTION_GOTOCLIPEA, "Goto clipboard EA", hotkey_action_handler_t(ACTION_GOTOCLIPEA), "Shift-G"),
            idaapi.action_desc_t(ACTION_GOTOCLIPFO, "Goto clipboard FO", hotkey_action_handler_t(ACTION_GOTOCLIPFO), "Ctrl-Shift-G"),
            idaapi.action_desc_t(ACTION_MAKESTR_16, "Make string (16-bit)", hotkey_action_handler_t(ACTION_MAKESTR_16), "Shift-A"),
            idaapi.action_desc_t(ACTION_DELETE_FUNC_OR_CHUNK, "Delete function or chunk", hotkey_action_handler_t(ACTION_DELETE_FUNC_OR_CHUNK), "Shift-D"),
        )
        for action in hotkey_actions:
            idaapi.register_action(action)
            self.registered_actions.append(action.name)

        # Add ui hook
        self.ui_hook = UI_Hook()
        self.ui_hook.hook()

        # Add IDB hook for function rename detection
        self.idb_hook = IDB_Hook()
        self.idb_hook.hook()

        # Add hexrays ui callback
        if idaapi.init_hexrays_plugin():
            addon = idaapi.addon_info_t()
            addon.id = "tw.l4ys.lazyida"
            addon.name = "LazyIDA"
            addon.producer = "Lays"
            addon.url = "https://github.com/L4ys/LazyIDA"
            addon.version = PLUGIN_VERSION
            idaapi.register_addon(addon)

            hx_actions = (
                idaapi.action_desc_t(ACTION_HX_REMOVERETTYPE, "Remove return type", hexrays_action_handler_t(ACTION_HX_REMOVERETTYPE), "v"),
                idaapi.action_desc_t(ACTION_HX_COPYEA, "Copy EA", hexrays_action_handler_t(ACTION_HX_COPYEA), "w", "Copy current EA", 0),
                idaapi.action_desc_t(ACTION_HX_COPYFO, "Copy FO", hexrays_action_handler_t(ACTION_HX_COPYFO), "Shift-W", "Copy current FO", 0),
                idaapi.action_desc_t(ACTION_HX_GOTOCLIPEA, "Goto clipboard EA", hexrays_action_handler_t(ACTION_HX_GOTOCLIPEA), "Shift-G"),
                idaapi.action_desc_t(ACTION_HX_GOTOCLIPFO, "Goto clipboard FO", hexrays_action_handler_t(ACTION_HX_GOTOCLIPFO), "Ctrl-Shift-G"),
                idaapi.action_desc_t(ACTION_HX_COPYNAME, "Copy name", hexrays_action_handler_t(ACTION_HX_COPYNAME), "c"),
                idaapi.action_desc_t(ACTION_HX_SETPREFIX, "Set prefix", hexrays_action_handler_t(ACTION_HX_SETPREFIX), "p"),
                idaapi.action_desc_t(ACTION_HX_SETPARENTPREFIX, "Set parent prefix", hexrays_action_handler_t(ACTION_HX_SETPARENTPREFIX), "Shift-P"),
                idaapi.action_desc_t(ACTION_HX_RENAMEFUNC, "Rename current function", hexrays_action_handler_t(ACTION_HX_RENAMEFUNC), "f"),
                idaapi.action_desc_t(ACTION_HX_AUTO_FIX_FUNC, "Auto-fix current function", hexrays_action_handler_t(ACTION_HX_AUTO_FIX_FUNC), "a"),
                idaapi.action_desc_t(ACTION_HX_ANNOTATE_CALLS, "Annotate all calls", hexrays_action_handler_t(ACTION_HX_ANNOTATE_CALLS)),
            )
            for action in hx_actions:
                idaapi.register_action(action)
                self.registered_hx_actions.append(action.name)

            self.hx_hook = HexRays_Hook()
            idaapi.install_hexrays_callback(self.hx_hook.callback)
            self.hexrays_inited = True

        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        pass

    def _install_message_filter(self):
        """Install a message filter to hide 'restored pseudocode from idb' messages."""
        try:
            import ida_kernwin
            # Store original msg function
            self.original_msg = ida_kernwin.msg
            
            def filtered_msg(text):
                """Filter out unwanted Hex-Rays messages."""
                if not text:
                    return
                text_lower = text.lower()
                # Filter messages with address prefix like "665690: restored microcode from idb"
                # Also handle messages that might have different formatting
                if ("restored pseudocode from idb" in text_lower or 
                    "restored microcode from idb" in text_lower or
                    ": restored pseudocode from idb" in text_lower or
                    ": restored microcode from idb" in text_lower):
                    return  # Don't display this message
                self.original_msg(text)
            
            # Replace msg with filtered version
            ida_kernwin.msg = filtered_msg
            
            # Also try to hook sys.stdout if possible (some messages might go through there)
            import sys
            if hasattr(sys, 'stdout') and sys.stdout:
                self.original_stdout_write = sys.stdout.write
                
                def filtered_stdout_write(s):
                    """Filter stdout messages."""
                    if s:
                        s_lower = s.lower()
                        # Filter messages with address prefix like "665690: restored microcode from idb"
                        # Also handle messages that might have different formatting
                        if ("restored pseudocode from idb" in s_lower or 
                            "restored microcode from idb" in s_lower or
                            ": restored pseudocode from idb" in s_lower or
                            ": restored microcode from idb" in s_lower):
                            return len(s)  # Return length to avoid errors, but don't write
                    return self.original_stdout_write(s)
                
                sys.stdout.write = filtered_stdout_write
            
            # Also try to hook idaapi.msg if it exists (some IDA versions use this)
            if hasattr(idaapi, 'msg'):
                self.original_idaapi_msg = idaapi.msg
                
                def filtered_idaapi_msg(text):
                    """Filter idaapi.msg messages."""
                    if not text:
                        return
                    text_lower = text.lower()
                    # Also handle messages that might have different formatting
                    if ("restored pseudocode from idb" in text_lower or 
                        "restored microcode from idb" in text_lower or
                        ": restored pseudocode from idb" in text_lower or
                        ": restored microcode from idb" in text_lower):
                        return
                    self.original_idaapi_msg(text)
                
                idaapi.msg = filtered_idaapi_msg
        except Exception as e:
            print(f"[!] Failed to install message filter: {e}")
            import traceback
            traceback.print_exc()

    def _uninstall_message_filter(self):
        """Restore original msg function."""
        try:
            import ida_kernwin
            if self.original_msg:
                ida_kernwin.msg = self.original_msg
            
            # Restore stdout if we hooked it
            import sys
            if hasattr(self, 'original_stdout_write') and sys.stdout and self.original_stdout_write:
                sys.stdout.write = self.original_stdout_write
            
            # Restore idaapi.msg if we hooked it
            if hasattr(self, 'original_idaapi_msg') and self.original_idaapi_msg:
                idaapi.msg = self.original_idaapi_msg
        except Exception as e:
            print(f"[!] Failed to uninstall message filter: {e}")

    def term(self):
        if hasattr(self, "ui_hook"):
            self.ui_hook.unhook()
        
        if hasattr(self, "idb_hook"):
            self.idb_hook.unhook()

        # Restore original message function
        self._uninstall_message_filter()

        # Unregister actions
        for action in self.registered_actions:
            idaapi.unregister_action(action)

        if self.hexrays_inited:
            # Unregister hexrays actions
            for action in self.registered_hx_actions:
                idaapi.unregister_action(action)
            if self.hx_hook:
                idaapi.remove_hexrays_callback(self.hx_hook.callback)
            idaapi.term_hexrays_plugin()

def PLUGIN_ENTRY():
    return LazyIDA_t()
