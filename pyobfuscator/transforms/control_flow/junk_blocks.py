import ast
import random

def _nm(nid, ctx=ast.Load):
    return ast.Name(id=nid, ctx=ctx())
def _cc(v):
    return ast.Constant(value=v)
def _assn(t, v):
    return ast.Assign(targets=[_nm(t, ast.Store)], value=v)
def _call(fn, args):
    return ast.Call(func=_nm(fn), args=args, keywords=[])
def _binop(a, op, b):
    return ast.BinOp(left=a, op=op, right=b)
def _sub(v, idx):
    return ast.Subscript(value=v, slice=_cc(idx), ctx=ast.Load())
def _cp(idx):
    return _sub(_nm('_CP'), idx)
def _jcp():

    return _cc(random.randint(100, 9999))

def _junk(prefix, dv):

    kind = random.randint(1, 23)
    if kind == 1: return _block1_dict_chain(prefix, dv)
    if kind == 2: return _block2_list_slice_sort(prefix, dv)
    if kind == 3: return _block3_set_ops(prefix, dv)
    if kind == 4: return _block4_pseudo_base64(prefix, dv)
    if kind == 5: return _block5_bytes_to_int(prefix, dv)
    if kind == 6: return _block6_string_split(prefix, dv)
    if kind == 7: return _block7_bit_decompose(prefix, dv)
    if kind == 8: return _block8_horner_poly(prefix, dv)
    if kind == 9: return _block9_fake_prime(prefix, dv)
    if kind == 10: return _block10_inline_class(prefix, dv)
    if kind == 11: return _block11_lambda_curry(prefix, dv)
    if kind == 12: return _block12_type_getattr(prefix, dv)
    if kind == 13: return _block13_generator_chain(prefix, dv)
    if kind == 14: return _block14_zip_enumerate(prefix, dv)
    if kind == 15: return _block15_dictcomp_filter(prefix, dv)
    if kind == 16: return _block16_context_manager(prefix, dv)
    if kind == 17: return _block17_iterator_protocol(prefix, dv)
    if kind == 18: return _block18_try_dependency(prefix, dv)
    if kind == 19: return _block19_fake_file_io(prefix, dv)
    if kind == 20: return _block20_fake_socket(prefix, dv)
    if kind == 21: return _block21_fake_cipher(prefix, dv)
    if kind == 22: return _block22_dynamic_type(prefix, dv)
    return _block23_getattr_chain(prefix, dv)

def _newvar(prefix):
    return f'{prefix}{random.randint(100000, 999999)}'

def _block1_dict_chain(p, dv):

    a = _newvar('_g'); b = _newvar('_g'); c = _newvar('_g')
    return [
        _assn(a, ast.DictComp(
            key=_nm('_k'), value=_binop(_cp(_binop(_nm('_k'), ast.Mod(), _cc(100))), ast.BitXor(), _cc(random.randint(1,255))),
            generators=[ast.comprehension(target=_nm('_k', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(random.randint(3,6))], keywords=[]), ifs=[], is_async=0)])),
        _assn(b, ast.Call(func=ast.Attribute(value=_nm(a), attr='get', ctx=ast.Load()), args=[_cc(random.randint(0,3)), _cc(random.randint(1,999))], keywords=[])),
        _assn(c, _binop(_binop(_call('sum', [ast.Call(func=ast.Attribute(value=_nm(a), attr='values', ctx=ast.Load()), args=[], keywords=[])]), ast.Mult(), _cc(random.randint(2,9))), ast.BitXor(), _nm(b))),
        _assn(dv, _binop(_cp(_binop(_nm(c), ast.Mod(), _cc(100))), ast.Add(), _nm(b))),
    ]

def _block2_list_slice_sort(p, dv):
    a = _newvar('_g'); b = _newvar('_g'); c = _newvar('_g')
    return [
        _assn(a, ast.ListComp(elt=_cp(_nm('_i')), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(random.randint(5,9))], keywords=[]), ifs=[], is_async=0)])),
        _assn(b, ast.BinOp(left=_nm(a), op=ast.Add(), right=ast.Subscript(value=_nm(a), slice=ast.Slice(lower=_cc(1), upper=None, step=_cc(2)), ctx=ast.Load()))),
        _assn(c, ast.Call(func=_nm('sorted'), args=[_nm(b)], keywords=[ast.keyword(arg='key', value=ast.Lambda(args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='_x')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=_binop(_nm('_x'), ast.Mod(), _cc(random.randint(3,13)))))])),
        _assn(dv, _binop(_call('sum', [ast.List(elts=[_sub(_nm(c), i) for i in range(min(3, random.randint(2,4)))], ctx=ast.Load())]), ast.BitXor(), _sub(_nm(c), _cc(-1)))),
    ]

def _block3_set_ops(p, dv):
    s1 = _newvar('_g'); s2 = _newvar('_g'); u = _newvar('_g'); inter = _newvar('_g')
    return [
        _assn(s1, ast.SetComp(elt=_cp(_nm('_i')), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(random.randint(5,9))], keywords=[]), ifs=[], is_async=0)])),
        _assn(s2, ast.SetComp(elt=_cp(_binop(_cc(random.randint(3,8)), ast.Sub(), _nm('_i'))), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(random.randint(5,9))], keywords=[]), ifs=[], is_async=0)])),
        _assn(u, ast.BinOp(left=_nm(s1), op=ast.BitOr(), right=_nm(s2))),
        _assn(inter, ast.BinOp(left=_nm(s1), op=ast.BitAnd(), right=_nm(s2))),
        _assn(dv, _binop(_binop(_call('len', [_nm(u)]), ast.Mult(), _call('sum', [_nm(inter)])), ast.Add(), _call('len', [ast.BinOp(left=_nm(s1), op=ast.Sub(), right=_nm(s2))]))),
    ]

def _block4_pseudo_base64(p, dv):
    raw = _newvar('_g'); enc = _newvar('_g'); rot = _newvar('_g')
    return [
        _assn(raw, ast.Call(func=_nm('bytes'), args=[ast.ListComp(elt=_binop(_cp(_nm('_i')), ast.BitAnd(), _cc(0xFF)), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(random.randint(4,8))], keywords=[]), ifs=[], is_async=0)])], keywords=[])),
        _assn(enc, ast.Call(func=ast.Attribute(value=_nm(raw), attr='hex', ctx=ast.Load()), args=[], keywords=[])),
        _assn(rot, ast.Call(func=ast.Attribute(value=_cc(''), attr='join', ctx=ast.Load()), args=[ast.GeneratorExp(elt=_call('chr', [_binop(_call('ord', [_nm('_c')]), ast.Add(), _cc(random.randint(5,20)))]), generators=[ast.comprehension(target=_nm('_c', ast.Store), iter=_nm(enc), ifs=[], is_async=0)])], keywords=[])),
        _assn(dv, _binop(_call('sum', [ast.GeneratorExp(elt=_call('ord', [_nm('_c')]), generators=[ast.comprehension(target=_nm('_c', ast.Store), iter=_nm(rot), ifs=[], is_async=0)])]), ast.BitAnd(), _cc(0xFFFF))),
    ]

def _block5_bytes_to_int(p, dv):
    ba = _newvar('_g'); ival = _newvar('_g'); hi = _newvar('_g'); lo = _newvar('_g')
    return [
        _assn(ba, ast.Call(func=_nm('bytearray'), args=[ast.ListComp(elt=_binop(_cp(_nm('_i')), ast.BitAnd(), _cc(0xFF)), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(4)], keywords=[]), ifs=[], is_async=0)])], keywords=[])),
        _assn(ival, ast.Call(func=ast.Attribute(value=_nm('int'), attr='from_bytes', ctx=ast.Load()), args=[_nm(ba), _cc('little')], keywords=[])),
        _assn(hi, _binop(_binop(_nm(ival), ast.RShift(), _cc(16)), ast.BitAnd(), _cc(0xFFFF))),
        _assn(lo, _binop(_nm(ival), ast.BitAnd(), _cc(0xFFFF))),
        _assn(dv, _binop(_binop(_binop(_nm(hi), ast.BitXor(), _nm(lo)), ast.BitXor(), _binop(_nm(hi), ast.LShift(), _cc(4))), ast.Mult(), _cp(_binop(_nm(lo), ast.Mod(), _cc(100))))),
    ]

def _block6_string_split(p, dv):
    tpl = _newvar('_g'); parts = _newvar('_g'); ints = _newvar('_g')
    return [
        _assn(tpl, ast.JoinedStr(values=[ast.FormattedValue(value=_binop(_cp(_cc(1)), ast.Mult(), _cc(1)), conversion=-1, format_spec=ast.JoinedStr(values=[_cc('04x')])), ast.FormattedValue(value=_binop(_cp(_cc(2)), ast.Add(), _cc(0)), conversion=-1, format_spec=ast.JoinedStr(values=[_cc('04x')]))])),
        _assn(parts, ast.ListComp(elt=ast.Subscript(value=_nm(tpl), slice=ast.Slice(lower=_nm('_i'), upper=_binop(_nm('_i'), ast.Add(), _cc(2)), step=None), ctx=ast.Load()), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(0), ast.Call(func=_nm('len'), args=[_nm(tpl)], keywords=[]), _cc(2)], keywords=[]), ifs=[], is_async=0)])),
        _assn(ints, ast.ListComp(elt=ast.Call(func=_nm('int'), args=[_nm('_p'), _cc(16)], keywords=[]), generators=[ast.comprehension(target=_nm('_p', ast.Store), iter=_nm(parts), ifs=[ast.Compare(left=ast.Call(func=_nm('int'), args=[_nm('_p'), _cc(16)], keywords=[]), ops=[ast.Gt()], comparators=[_cc(0)])], is_async=0)])),
        _assn(dv, _binop(_call('sum', [_nm(ints)]), ast.FloorDiv(), ast.Call(func=_nm('max'), args=[_call('len', [_nm(ints)]), _cc(1)], keywords=[]))),
    ]

def _block7_bit_decompose(p, dv):
    v = _newvar('_g'); lo = _newvar('_g'); mid = _newvar('_g'); hi = _newvar('_g'); r = _newvar('_g')
    return [
        _assn(v, _cp(_binop(_nm(dv), ast.Mod(), _cc(100)))),
        _assn(lo, _binop(_nm(v), ast.BitAnd(), _cc(0xFF))),
        _assn(mid, _binop(_binop(_nm(v), ast.RShift(), _cc(8)), ast.BitAnd(), _cc(0xFF))),
        _assn(hi, _binop(_binop(_nm(v), ast.RShift(), _cc(16)), ast.BitAnd(), _cc(0xFF))),
        _assn(r, _binop(_binop(_binop(_nm(lo), ast.LShift(), _cc(16)), ast.BitOr(), _binop(_nm(mid), ast.LShift(), _cc(8))), ast.BitOr(), _nm(hi))),
        _assn(dv, _binop(_binop(_nm(v), ast.BitXor(), _nm(r)), ast.Mult(), _cp(_nm(lo)))),
    ]

def _block8_horner_poly(p, dv):
    coeffs = _newvar('_g'); x = _newvar('_g'); result = _newvar('_g')
    stmts = [
        _assn(coeffs, ast.ListComp(elt=_binop(_cp(_nm('_i')), ast.BitAnd(), _cc(0xF)), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(random.randint(3,6))], keywords=[]), ifs=[], is_async=0)])),
        _assn(x, _binop(_nm(dv), ast.Mod(), _cc(256))),
        _assn(result, _cc(0)),
    ]

    loop_var = _nm('_c')
    stmts.append(ast.For(
        target=_nm('_c', ast.Store),
        iter=ast.Subscript(value=_nm(coeffs), slice=ast.Slice(lower=None, upper=None, step=_cc(-1)), ctx=ast.Load()),
        body=[ast.Assign(targets=[_nm(result, ast.Store)], value=_binop(_binop(_nm(result), ast.Mult(), _nm(x)), ast.Add(), loop_var))],
        orelse=[]))
    stmts.append(_assn(dv, _binop(_nm(result), ast.BitAnd(), _cc(0xFFFF))))
    return stmts

def _block9_fake_prime(p, dv):
    n = _newvar('_g'); is_p = _newvar('_g'); d = _newvar('_g')
    stmts = [
        _assn(n, _binop(ast.Call(func=_nm('abs'), args=[_nm(dv)], keywords=[]), ast.Mod(), _cc(100))),
        _assn(n, _binop(_nm(n), ast.Add(), _cc(10))),
        _assn(is_p, _cc(1)),
        _assn(d, _cc(2)),
        ast.While(test=ast.Compare(left=_nm(d), ops=[ast.Lt()], comparators=[ast.Call(func=_nm('min'), args=[_nm(n), _cc(12)], keywords=[])]),
                  body=[ast.If(test=ast.Compare(left=_binop(_nm(n), ast.Mod(), _nm(d)), ops=[ast.Eq()], comparators=[_cc(0)]),
                                body=[ast.Assign(targets=[_nm(is_p, ast.Store)], value=_cc(0))], orelse=[]),
                        ast.Assign(targets=[_nm(d, ast.Store)], value=_binop(_nm(d), ast.Add(), _cc(1)))],
                  orelse=[]),
    ]
    stmts.append(_assn(dv, _nm(n) if _binop(_nm(is_p), ast.Add(), _cc(0)) is not None else _binop(_nm(n), ast.Mult(), _cc(2))))

    stmts.pop()
    stmts.append(_assn(dv, ast.IfExp(test=_nm(is_p), body=_nm(n), orelse=_binop(_nm(n), ast.Mult(), _cc(2)))))
    return stmts

def _block10_inline_class(p, dv):
    cn = _newvar('_g'); inst = _newvar('_g')
    return [
        ast.ClassDef(name=cn, bases=[], keywords=[], body=[
            ast.FunctionDef(name='_t', args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s'), ast.arg(arg='x')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=[ast.Assign(targets=[ast.Attribute(value=_nm('s'), attr='v', ctx=ast.Store())], value=_binop(ast.Attribute(value=_nm('s'), attr='v', ctx=ast.Load()), ast.BitXor(), _nm('x'))), ast.Return(value=_nm('s'))], decorator_list=[]),
            ast.FunctionDef(name='_g', args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=[ast.Return(value=ast.Attribute(value=_nm('s'), attr='v', ctx=ast.Load()))], decorator_list=[]),
            ast.FunctionDef(name='__init__', args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s'), ast.arg(arg='v')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=[ast.Assign(targets=[ast.Attribute(value=_nm('s'), attr='v', ctx=ast.Store())], value=_nm('v'))], decorator_list=[]),
        ], decorator_list=[]),
        _assn(inst, ast.Call(func=_nm(cn), args=[_nm(dv)], keywords=[])),
        ast.Expr(value=ast.Call(func=ast.Attribute(value=ast.Call(func=ast.Attribute(value=_nm(inst), attr='_t', ctx=ast.Load()), args=[_cp(_cc(1))], keywords=[]), attr='_t', ctx=ast.Load()), args=[_cp(_cc(2))], keywords=[])),
        _assn(dv, _binop(ast.Call(func=ast.Attribute(value=_nm(inst), attr='_g', ctx=ast.Load()), args=[], keywords=[]), ast.BitXor(), _cp(_cc(3)))),
    ]

def _block11_lambda_curry(p, dv):
    mk = _newvar('_g'); f1 = _newvar('_g'); f2 = _newvar('_g'); r1 = _newvar('_g'); r2 = _newvar('_g')
    return [
        _assn(mk, ast.Lambda(args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='_n')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=ast.Lambda(args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='_x')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=_binop(_binop(_nm('_x'), ast.Add(), _nm('_n')), ast.BitXor(), _binop(_nm('_x'), ast.Sub(), _nm('_n')))))),
        _assn(f1, ast.Call(func=_nm(mk), args=[_cp(_cc(1))], keywords=[])),
        _assn(f2, ast.Call(func=_nm(mk), args=[_cp(_cc(2))], keywords=[])),
        _assn(r1, ast.Call(func=_nm(f1), args=[_nm(dv)], keywords=[])),
        _assn(r2, ast.Call(func=_nm(f2), args=[_nm(r1)], keywords=[])),
        _assn(dv, _binop(ast.Call(func=_nm(f1), args=[_nm(r2)], keywords=[]), ast.Add(), ast.Call(func=_nm(f2), args=[_nm(r1)], keywords=[]))),
    ]

def _block12_type_getattr(p, dv):
    at = _newvar('_g'); obj = _newvar('_g'); va = _newvar('_g'); vb = _newvar('_g')
    return [
        _assn(at, ast.Lambda(args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='_n')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=_nm('_n'))),
        _assn(obj, ast.Call(func=_nm('type'), args=[_cc(''), (_cc(object),), ast.Dict(keys=[_cc('_a'), _cc('_b')], values=[ast.Call(func=_nm(at), args=[_cp(_cc(1))], keywords=[]), ast.Call(func=_nm(at), args=[_cp(_cc(2))], keywords=[])])], keywords=[])),
        _assn(va, ast.Call(func=_nm('getattr'), args=[_nm(obj), _cc('_a')], keywords=[])),
        _assn(vb, ast.Call(func=_nm('getattr'), args=[_nm(obj), _cc('_b')], keywords=[])),
        _assn(dv, _binop(_binop(_nm(va), ast.BitXor(), _nm(vb)), ast.BitXor(), _cp(_cc(3)))),
    ]

def _block13_generator_chain(p, dv):
    g2 = _newvar('_g')
    return [
        _assn(dv, _binop(ast.Call(func=_nm('sum'), args=[ast.GeneratorExp(elt=_binop(_nm('_y'), ast.BitXor(), _cp(_binop(_nm('_y'), ast.Mod(), _cc(100)))), generators=[ast.comprehension(target=_nm('_y', ast.Store), iter=ast.GeneratorExp(elt=_binop(_nm('_x'), ast.Mult(), _nm('_x')), generators=[ast.comprehension(target=_nm('_x', ast.Store), iter=ast.GeneratorExp(elt=_cp(_nm('_i')), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(random.randint(4,8))], keywords=[]), ifs=[], is_async=0)]), ifs=[ast.Compare(left=_binop(_nm('_x'), ast.Mod(), _cc(2)), ops=[ast.Eq()], comparators=[_cc(0)])], is_async=0)]), ifs=[], is_async=0)])], keywords=[]), ast.BitAnd(), _cc(0xFFFF))),
    ]

def _block14_zip_enumerate(p, dv):
    a = _newvar('_g'); b = _newvar('_g'); pairs = _newvar('_g'); idxed = _newvar('_g')
    return [
        _assn(a, ast.ListComp(elt=_cp(_nm('_i')), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(4)], keywords=[]), ifs=[], is_async=0)])),
        _assn(b, ast.ListComp(elt=_cp(_binop(_cc(7), ast.Sub(), _nm('_i'))), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(4)], keywords=[]), ifs=[], is_async=0)])),
        _assn(pairs, ast.Call(func=_nm('list'), args=[ast.Call(func=_nm('zip'), args=[_nm(a), _nm(b)], keywords=[])], keywords=[])),
        _assn(idxed, ast.ListComp(elt=ast.Tuple(elts=[_nm('_j'), _nm('_p'), _nm('_q')], ctx=ast.Load()), generators=[ast.comprehension(target=ast.Tuple(elts=[_nm('_j', ast.Store), ast.Tuple(elts=[_nm('_p', ast.Store), _nm('_q', ast.Store)], ctx=ast.Store())], ctx=ast.Store()), iter=ast.Call(func=_nm('enumerate'), args=[_nm(pairs)], keywords=[]), ifs=[], is_async=0)])),
        _assn(dv, _call('sum', [ast.GeneratorExp(elt=_binop(_nm('_p'), ast.BitXor(), _nm('_q')), generators=[ast.comprehension(target=ast.Tuple(elts=[_nm('_j', ast.Store), _nm('_p', ast.Store), _nm('_q', ast.Store)], ctx=ast.Store()), iter=_nm(idxed), ifs=[], is_async=0)])])),
    ]

def _block15_dictcomp_filter(p, dv):
    d = _newvar('_g'); vals = _newvar('_g')
    return [
        _assn(d, ast.DictComp(key=_nm('_i'), value=_binop(_cp(_nm('_i')), ast.BitXor(), _cp(_binop(_nm('_i'), ast.Add(), _cc(3)))), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(random.randint(6,10))], keywords=[]), ifs=[ast.Compare(left=_binop(_cp(_nm('_i')), ast.Mod(), _cc(2)), ops=[ast.Eq()], comparators=[_cc(0)])], is_async=0)])),
        _assn(vals, ast.Call(func=_nm('list'), args=[ast.Call(func=ast.Attribute(value=_nm(d), attr='values', ctx=ast.Load()), args=[], keywords=[])], keywords=[])),
        ast.Assign(targets=[_nm(dv, ast.Store)], value=_binop(ast.Call(func=_nm('sum'), args=[ast.Call(func=ast.Attribute(value=_nm(d), attr='keys', ctx=ast.Load()), args=[], keywords=[])], keywords=[]), ast.Mult(), ast.Subscript(value=_nm(vals), slice=_binop(ast.Call(func=_nm('len'), args=[_nm(vals)], keywords=[]), ast.FloorDiv(), _cc(2)), ctx=ast.Load()))),
    ]

def _block16_context_manager(p, dv):
    cn = _newvar('_g'); ctx = _newvar('_g')
    return [
        ast.ClassDef(name=cn, bases=[], keywords=[], body=[
            ast.FunctionDef(name='__enter__', args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=[ast.Assign(targets=[ast.Attribute(value=_nm('s'), attr='_t', ctx=ast.Store())], value=_nm(dv)), ast.Return(value=_nm('s'))], decorator_list=[]),
            ast.FunctionDef(name='__exit__', args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s'), ast.arg(arg='_a'), ast.arg(arg='_b'), ast.arg(arg='_c')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=[ast.Assign(targets=[ast.Attribute(value=_nm('s'), attr='_t', ctx=ast.Store())], value=_binop(ast.Attribute(value=_nm('s'), attr='_t', ctx=ast.Load()), ast.BitXor(), _cp(_binop(ast.Attribute(value=_nm('s'), attr='_t', ctx=ast.Load()), ast.Mod(), _cc(100))))), ], decorator_list=[]),
        ], decorator_list=[]),
        _assn(ctx, ast.Call(func=_nm(cn), args=[], keywords=[])),
        ast.With(items=[ast.withitem(context_expr=_nm(ctx), optional_vars=_nm('_c'))], body=[ast.AugAssign(target=_nm('_c', ast.Store()), op=ast.Add(), value=_cp(_cc(1)))]),
        _assn(dv, ast.Attribute(value=_nm(ctx), attr='_t', ctx=ast.Load())),
    ]

def _block17_iterator_protocol(p, dv):
    cn = _newvar('_g'); acc = _newvar('_g')
    return [
        ast.ClassDef(name=cn, bases=[], keywords=[], body=[
            ast.FunctionDef(name='__init__', args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s'), ast.arg(arg='_n')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=[ast.Assign(targets=[ast.Attribute(value=_nm('s'), attr='n', ctx=ast.Store())], value=_nm('_n')), ast.Assign(targets=[ast.Attribute(value=_nm('s'), attr='i', ctx=ast.Store())], value=_cc(0))], decorator_list=[]),
            ast.FunctionDef(name='__iter__', args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=[ast.Return(value=_nm('s'))], decorator_list=[]),
            ast.FunctionDef(name='__next__', args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=[ast.If(test=ast.Compare(left=ast.Attribute(value=_nm('s'), attr='i', ctx=ast.Load()), ops=[ast.GtE()], comparators=[ast.Attribute(value=_nm('s'), attr='n', ctx=ast.Load())]), body=[ast.Raise(exc=ast.Call(func=_nm('StopIteration'), args=[], keywords=[]), cause=None)], orelse=[]), ast.AugAssign(target=ast.Attribute(value=_nm('s'), attr='i', ctx=ast.Store()), op=ast.Add(), value=_cc(1)), ast.Return(value=_cp(_binop(ast.Attribute(value=_nm('s'), attr='i', ctx=ast.Load()), ast.Mod(), _cc(100))))], decorator_list=[]),
        ], decorator_list=[]),
        _assn(acc, _cc(0)),
        ast.For(target=_nm('_v', ast.Store), iter=ast.Call(func=_nm(cn), args=[_cc(random.randint(3,6))], keywords=[]), body=[ast.AugAssign(target=_nm(acc, ast.Store()), op=ast.BitXor(), value=_nm('_v'))]),
        _assn(dv, _nm(acc)),
    ]

def _block18_try_dependency(p, dv):
    a = _newvar('_g'); b = _newvar('_g'); d = _newvar('_g')
    return [
        ast.Try(
            body=[
                _assn(a, _cp(_binop(_nm(dv), ast.Mod(), _cc(100)))),
                _assn(b, _cp(_binop(_binop(_nm(a), ast.Add(), _cc(5)), ast.Mod(), _cc(100)))),
            ],
            handlers=[ast.ExceptHandler(type=None, name=None, body=[_assn(a, _cp(_cc(0))), _assn(b, _cp(_cc(1)))])],
            orelse=[_assn(d, _binop(_binop(_nm(a), ast.LShift(), _cc(8)), ast.BitOr(), _nm(b)))],
            finalbody=[
                _assn(dv, ast.IfExp(
                    test=ast.Call(func=_nm('hasattr'), args=[ast.Call(func=_nm('locals'), args=[], keywords=[]), _cc(d)], keywords=[]),
                    body=_nm(d),
                    orelse=_binop(_nm(a), ast.BitXor(), _nm(b))))
            ])
    ]

def _block19_fake_file_io(p, dv):
    f = _newvar('_g'); sz = _newvar('_g')
    return [
        ast.With(
            items=[ast.withitem(
                context_expr=ast.Call(func=_nm('open'), args=[
                    ast.Attribute(value=ast.Call(func=_nm('__import__'), args=[_cc('os')], keywords=[]), attr='devnull', ctx=ast.Load()),
                    _cc('wb')], keywords=[]),
                optional_vars=_nm(f))],
            body=[
                ast.Expr(value=ast.Call(func=ast.Attribute(value=_nm(f), attr='write', ctx=ast.Load()), args=[ast.Call(func=_nm('bytes'), args=[ast.ListComp(elt=_binop(_cp(_nm('_i')), ast.BitAnd(), _cc(0xFF)), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(random.randint(3,6))], keywords=[]), ifs=[], is_async=0)])], keywords=[])], keywords=[])),
                ast.Expr(value=ast.Call(func=ast.Attribute(value=_nm(f), attr='flush', ctx=ast.Load()), args=[], keywords=[])),
                _assn(sz, ast.Call(func=ast.Attribute(value=_nm(f), attr='tell', ctx=ast.Load()), args=[], keywords=[])),
            ]),
        _assn(dv, _binop(_nm(sz), ast.Mult(), _cp(_cc(1)))),
    ]

def _block20_fake_socket(p, dv):
    sock = _newvar('_g'); pkt = _newvar('_g'); r = _newvar('_g')
    return [
        _assn(sock, ast.Call(func=_nm('type'), args=[_cc(''), (_cc(object),), ast.Dict(keys=[
            _cc('send'), _cc('recv')
        ], values=[
            ast.Lambda(args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s'), ast.arg(arg='_d')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=_binop(ast.Call(func=_nm('len'), args=[_nm('_d')], keywords=[]), ast.Mod(), _cc(256))),
            ast.Lambda(args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s'), ast.arg(arg='_n')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=ast.Call(func=_nm('bytes'), args=[ast.ListComp(elt=_binop(_cp(_binop(_nm('_i'), ast.Mod(), _cc(100))), ast.BitAnd(), _cc(0xFF)), generators=[ast.comprehension(target=_nm('_i', ast.Store), iter=ast.Call(func=_nm('range'), args=[_nm('_n')], keywords=[]), ifs=[], is_async=0)])], keywords=[])),
        ])], keywords=[])),
        _assn(pkt, ast.Call(func=_nm('bytes'), args=[ast.List(elts=[_binop(_nm(dv), ast.BitAnd(), _cc(0xFF)), _binop(_binop(_nm(dv), ast.RShift(), _cc(8)), ast.BitAnd(), _cc(0xFF))], ctx=ast.Load())], keywords=[])),
        _assn(r, ast.Call(func=ast.Attribute(value=_nm(sock), attr='send', ctx=ast.Load()), args=[_nm(pkt)], keywords=[])),
        _assn(dv, _binop(ast.Call(func=_nm('sum'), args=[ast.Call(func=ast.Attribute(value=_nm(sock), attr='recv', ctx=ast.Load()), args=[_nm(r)], keywords=[])], keywords=[]), ast.BitXor(), _nm(r))),
    ]

def _block21_fake_cipher(p, dv):
    state = _newvar('_g'); t = _newvar('_g')
    return [
        _assn(state, ast.List(elts=[_binop(_nm(dv), ast.BitAnd(), _cc(0xFF)), _binop(_binop(_nm(dv), ast.RShift(), _cc(8)), ast.BitAnd(), _cc(0xFF)), _binop(_binop(_nm(dv), ast.RShift(), _cc(16)), ast.BitAnd(), _cc(0xFF)), _binop(_binop(_nm(dv), ast.RShift(), _cc(24)), ast.BitAnd(), _cc(0xFF))], ctx=ast.Load())),
        ast.For(target=_nm('_r', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(random.randint(3,5))], keywords=[]), body=[
            _assn(t, _sub(_nm(state), _cc(3))),
            ast.For(target=_nm('_k', ast.Store), iter=ast.Call(func=_nm('range'), args=[_cc(3), _cc(0), _cc(-1)], keywords=[]), body=[
                ast.Assign(targets=[_sub(_nm(state), _nm('_k'))], value=_binop(_sub(_nm(state), _binop(_nm('_k'), ast.Sub(), _cc(1))), ast.BitXor(), _nm(t))),
            ]),
            ast.Assign(targets=[_sub(_nm(state), _cc(0))], value=_binop(_nm(t), ast.BitXor(), _cp(_binop(_nm('_r'), ast.Mod(), _cc(100))))),
        ]),
        _assn(dv, _binop(_binop(_binop(_binop(_sub(_nm(state), _cc(0)), ast.LShift(), _cc(24)), ast.BitOr(), _binop(_sub(_nm(state), _cc(1)), ast.LShift(), _cc(16))), ast.BitOr(), _binop(_sub(_nm(state), _cc(2)), ast.LShift(), _cc(8))), ast.BitOr(), _sub(_nm(state), _cc(3)))),
    ]

def _block22_dynamic_type(p, dv):
    dyn = _newvar('_g'); di = _newvar('_g')
    return [
        _assn(dyn, ast.Call(func=_nm('type'), args=[_cc(''), (_cc(object),), ast.Dict(keys=[_cc('_a'), _cc('_b')], values=[
            _cp(_cc(1)),
            ast.Lambda(args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s'), ast.arg(arg='_x')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=_binop(_nm('_x'), ast.BitXor(), ast.Attribute(value=_nm('s'), attr='_a', ctx=ast.Load()))),
        ])], keywords=[])),
        _assn(di, ast.Call(func=_nm(dyn), args=[], keywords=[])),
        ast.Assign(targets=[ast.Attribute(value=_nm(di), attr='_a', ctx=ast.Store())], value=_cp(_cc(2))),
        _assn(dv, ast.Call(func=ast.Attribute(value=_nm(di), attr='_b', ctx=ast.Load()), args=[_nm(dv)], keywords=[])),
    ]

def _block23_getattr_chain(p, dv):
    mod = _newvar('_g'); fn = _newvar('_g'); sz = _newvar('_g')
    return [
        _assn(mod, ast.Call(func=_nm('__import__'), args=[_cc('sys')], keywords=[])),
        _assn(fn, ast.Call(func=_nm('getattr'), args=[_nm(mod), _cc('getsizeof'), ast.Lambda(args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='_x')], kwonlyargs=[], kw_defaults=[], defaults=[]), body=ast.Call(func=_nm('len'), args=[ast.Call(func=_nm('str'), args=[_nm('_x')], keywords=[])], keywords=[]))], keywords=[])),
        _assn(sz, ast.Call(func=_nm(fn), args=[_nm(dv)], keywords=[])),
        _assn(dv, _binop(_nm(sz), ast.BitXor(), ast.Call(func=_nm('len'), args=[ast.Call(func=_nm('getattr'), args=[_nm(mod), _cc('path'), ast.List(elts=[_cc('.')], ctx=ast.Load())], keywords=[])], keywords=[]))),
    ]
