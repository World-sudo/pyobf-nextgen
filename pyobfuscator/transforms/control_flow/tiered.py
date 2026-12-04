import ast, random, base64

def _n(id_, ctx=ast.Load): return ast.Name(id=id_, ctx=ctx())
def _c(v): return ast.Constant(value=v)
def _call(fn, args): return ast.Call(func=_n(fn), args=args, keywords=[])

def _encrypt_string(s, layers):
    current = s
    decoders = []
    for _ in range(layers):
        choice = random.randint(1, 4)
        if choice == 1:
            encoded = base64.b64encode(current.encode('utf-8')).decode('ascii')
            if all(32 <= ord(c) < 127 or c == '=' for c in encoded):
                current = encoded; decoders.insert(0, ('base64', None))
            else:
                current = current[::-1]; decoders.insert(0, ('reverse', None))
        elif choice == 2:
            current = current[::-1]; decoders.insert(0, ('reverse', None))
        elif choice == 3:
            key = random.randint(1, 255)
            current = ''.join(chr((ord(c) ^ key)) if ord(c) < 256 else c for c in current)
            decoders.insert(0, ('xor', key))
        else:
            n = random.randint(3, 50)
            current = ''.join(chr((ord(c) + n) % 256) if ord(c) < 256 else c for c in current)
            decoders.insert(0, ('offset_sub', n))

    inner = _n('_s')
    for dtype, param in decoders:
        if dtype == 'base64':
            inner = ast.Call(func=ast.Attribute(
                value=ast.Call(func=ast.Attribute(
                    value=_call('__import__', [_c('base64')]),
                    attr='b64decode', ctx=ast.Load()), args=[inner], keywords=[]),
                attr='decode', ctx=ast.Load()), args=[_c('utf-8')], keywords=[])
        elif dtype == 'reverse':
            inner = ast.Subscript(value=inner, slice=ast.Slice(lower=None, upper=None, step=_c(-1)), ctx=ast.Load())
        elif dtype == 'xor':
            k = param

            inner = ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
                args=[ast.GeneratorExp(elt=_call('chr', [ast.IfExp(
                    test=ast.Compare(left=_call('ord', [_n('_c')]), ops=[ast.Lt()], comparators=[_c(256)]),
                    body=ast.BinOp(_call('ord', [_n('_c')]), ast.BitXor(), _c(k)),
                    orelse=_call('ord', [_n('_c')]))]),
                    generators=[ast.comprehension(target=_n('_c', ast.Store), iter=inner, ifs=[], is_async=0)])],
                keywords=[])
        elif dtype == 'offset_sub':
            nv = param

            inner = ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
                args=[ast.GeneratorExp(elt=_call('chr', [ast.IfExp(
                    test=ast.Compare(left=_call('ord', [_n('_c')]), ops=[ast.Lt()], comparators=[_c(256)]),
                    body=ast.BinOp(ast.BinOp(_call('ord', [_n('_c')]), ast.Sub(), _c(nv)), ast.Mod(), _c(256)),
                    orelse=_call('ord', [_n('_c')]))]),
                    generators=[ast.comprehension(target=_n('_c', ast.Store), iter=inner, ifs=[], is_async=0)])],
                keywords=[])
    return ast.Call(func=ast.Lambda(
        args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='_s')], kwonlyargs=[], kw_defaults=[], defaults=[]),
        body=inner), args=[_c(current)], keywords=[])

def _int_to_expr(v):
    m = random.randint(1, 4)
    if m == 1:
        a = random.randint(2, 15)
        return ast.BinOp(left=ast.BinOp(_c(v * a), op=ast.Add(), right=_c(0)), op=ast.FloorDiv(), right=_c(a))
    elif m == 2:
        r = random.randint(1, 255)
        return ast.BinOp(left=ast.BinOp(_c(v ^ r), op=ast.BitXor(), right=_c(r)), op=ast.Add(), right=_c(0))
    elif m == 3:
        d = random.randint(2, 10); q = v // d; r = v % d
        return ast.BinOp(left=ast.BinOp(_c(q), op=ast.Mult(), right=_c(d)), op=ast.Add(), right=_c(r))
    else:
        ofs = random.randint(10, 100)
        return ast.BinOp(left=ast.BinOp(_c(v + ofs), op=ast.Add(), right=_c(ofs)), op=ast.Sub(), right=_c(ofs * 2))

class TieredObfuscator(ast.NodeTransformer):
    def __init__(self, mode='light', seed=None):
        if seed is not None: random.seed(seed)
        self.mode = mode; self._used = set(); self._sids = set()
    def _fresh(self, p='_tv'):
        while True:
            v = f'{p}{random.randint(10000,99999)}'
            if v not in self._used: self._used.add(v); return v
    def _layers(self): return random.randint(3,5) if self.mode=='heavy' else random.randint(1,2)
    def _should(self,s): return isinstance(s,str) and len(s)>=4 and s!='utf-8'
    def _next_sid(self):
        while True:
            v=random.randint(1000,99999)
            if v not in self._sids: self._sids.add(v); return v
    def _yield(self,n): return any(isinstance(x,(ast.Yield,ast.YieldFrom)) for x in ast.walk(n))
    def _has(self,ss): return any(isinstance(x,(ast.If,ast.While,ast.For)) for x in ss)

    def visit_Constant(self, node):
        if isinstance(node.value, str) and self._should(node.value):
            return _encrypt_string(node.value, self._layers())
        if isinstance(node.value, int) and node.value not in (0,1,-1) and self.mode=='heavy':
            return _int_to_expr(node.value)
        return node

    def visit_Dict(self, node):
        node.keys = [self.visit(k) for k in node.keys]
        node.values = [self.visit(v) for v in node.values]
        return node

    def visit_Attribute(self, node):
        node.value = self.visit(node.value); return node

    def visit_Assign(self, node):
        node.targets = [self.visit(t) for t in node.targets]
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, int) and node.value.value not in (0,1,-1):
            node.value = _int_to_expr(node.value.value); return node
        node.value = self.visit(node.value); return node

    def visit_AugAssign(self, node):
        node.target = self.visit(node.target)
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, int) and node.value.value not in (0,1,-1):
            node.value = _int_to_expr(node.value.value); return node
        node.value = self.visit(node.value); return node

    def visit_JoinedStr(self, node):
        parts=[]
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                if self._should(val.value): parts.append(_encrypt_string(val.value, self._layers()))
                elif val.value: parts.append(val)
            elif isinstance(val, ast.FormattedValue): parts.append(_call('str',[val.value]))
            else: parts.append(val)
        if not parts: return _c('')
        if len(parts)==1: return parts[0]
        r=parts[0]
        for p in parts[1:]: r=ast.BinOp(left=r,op=ast.Add(),right=p)
        return r

    def visit_FunctionDef(self, node):
        node.args = self.visit(node.args)
        node.decorator_list = [self.visit(d) for d in node.decorator_list]
        node.body = [self.visit(s) for s in node.body]
        if self._yield(node) or isinstance(node, ast.AsyncFunctionDef): return node
        if len(node.body)>=3 and self._has(node.body): node = self._flatten(node)
        return node
    visit_AsyncFunctionDef = visit_FunctionDef

    def _flatten(self, func):
        self._sids=set(); ss=func.body; blocks=[]; cur=[]
        for s in ss:
            if isinstance(s,(ast.If,ast.While,ast.For)):
                if cur: blocks.append(('seq',cur)); cur=[]
                blocks.append(('ctrl',[s]))
            elif isinstance(s,(ast.Return,ast.Raise)):
                cur.append(s); blocks.append(('term',cur)); cur=[]
            else: cur.append(s)
        if cur: blocks.append(('seq',cur))
        if len(blocks)<2: return func
        b2=[]
        for k,b in blocks:
            b2.append((k,b))
            cnt = random.randint(1,3) if self.mode=='heavy' else (1 if random.random()<0.4 else 0)
            for _ in range(cnt): b2.append(('dead', self._dead()))
        blocks=b2
        es = self._next_sid()
        for i in range(len(blocks)): sid=self._next_sid(); blocks[i]=(blocks[i][0],blocks[i][1],sid)
        sv = self._fresh('_st_')
        body = [ast.Assign(targets=[_n(sv,ast.Store)], value=_c(blocks[0][2]))]
        first=None
        for idx,(k,b,sid) in enumerate(blocks):
            bb=list(b); nxt=es
            for j in range(idx+1,len(blocks)): nxt=blocks[j][2]; break
            if k!='term': bb.append(ast.Assign(targets=[_n(sv,ast.Store)], value=_c(nxt)))
            test=ast.Compare(left=_n(sv),ops=[ast.Eq()],comparators=[_c(sid)])
            ni=ast.If(test=test,body=bb,orelse=[])
            if first is None: first=ni
            else:
                cur=first
                while cur.orelse: cur=cur.orelse[0]
                cur.orelse=[ni]
        cur=first
        while cur.orelse: cur=cur.orelse[0]
        cur.orelse=[ast.Break()]
        body.append(ast.While(test=_c(True),body=[first],orelse=[]))
        func.body=body; return func

    def _dead(self):
        v=self._fresh('_tdd_')
        if self.mode=='heavy':
            return [ast.If(test=ast.Compare(left=_c(1),ops=[ast.Eq()],comparators=[_c(0)]),
                body=[ast.Assign(targets=[_n(v,ast.Store)],value=_c(random.randint(1,999))),
                       ast.Expr(value=ast.BinOp(_n(v),ast.BitXor(),_c(random.randint(0,255))))],orelse=[])]
        return [ast.If(test=ast.Compare(left=_c(1),ops=[ast.Eq()],comparators=[_c(0)]),body=[ast.Pass()],orelse=[])]

def obfuscate_file(inp, outp, mode='light', seed=None):
    with open(inp,'r',encoding='utf-8') as f: src=f.read()
    t=ast.parse(src)
    obf=TieredObfuscator(mode=mode,seed=seed)
    t=obf.visit(t); ast.fix_missing_locations(t)
    r=ast.unparse(t)
    with open(outp,'w',encoding='utf-8') as f:
        f.write('# -*- coding: utf-8 -*-\n'); f.write(r)
