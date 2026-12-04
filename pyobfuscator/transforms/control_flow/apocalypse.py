import ast, random, zlib, re

def _n(id_, ctx=ast.Load): return ast.Name(id=id_, ctx=ctx())
def _c(v): return ast.Constant(value=v)
def _call(fn, args): return ast.Call(func=_n(fn), args=args, keywords=[])
def _binop(a,op,b): return ast.BinOp(left=a,op=op,right=b)
def _assign(v,val): return ast.Assign(targets=[_n(v,ast.Store)],value=val)
def _expr(val): return ast.Expr(value=val)

def _make_true_func():
    name = f'_op_t_{random.randint(10000,99999)}'
    return ast.FunctionDef(name=name, args=ast.arguments(posonlyargs=[],args=[],kwonlyargs=[],kw_defaults=[],defaults=[]),
        body=[ast.Return(value=ast.Compare(left=ast.Call(func=ast.Attribute(
            value=_call('__import__',[_c('sys')]),attr='getrecursionlimit',ctx=ast.Load()),
            args=[],keywords=[]), ops=[ast.Gt()], comparators=[_c(0)]))], decorator_list=[]), name

def _make_false_func():
    name = f'_op_f_{random.randint(10000,99999)}'
    return ast.FunctionDef(name=name, args=ast.arguments(posonlyargs=[],args=[],kwonlyargs=[],kw_defaults=[],defaults=[]),
        body=[ast.Return(value=ast.Compare(left=ast.Call(func=ast.Attribute(
            value=_call('__import__',[_c('sys')]),attr='getrecursionlimit',ctx=ast.Load()),
            args=[],keywords=[]), ops=[ast.Lt()], comparators=[_c(0)]))], decorator_list=[]), name

class StringEncryptor:
    @classmethod
    def encrypt(cls,s,layers=None):
        if layers is None: layers=random.randint(12,25)
        b=s.encode('utf-8'); decs=[]
        for _ in range(layers):
            a=random.choice(['xor','rev','rot','zlib'])
            if a=='xor': k=random.randint(1,255); b=bytes(x^k for x in b); decs.append(('xor',k))
            elif a=='rev': b=b[::-1]; decs.append(('rev',None))
            elif a=='rot': n=random.randint(3,50); b=bytes((x+n)%256 for x in b); decs.append(('rot',n))
            else: b=zlib.compress(b); decs.append(('zlib',None))
        payload=b.hex()
        inner=ast.Call(func=ast.Attribute(value=ast.Call(func=_n('bytes'),args=[],keywords=[]),attr='fromhex',ctx=ast.Load()),args=[_n('_s')],keywords=[])
        for a,p in reversed(decs):
            if a=='xor': inner=ast.Call(func=_n('bytes'),args=[ast.GeneratorExp(elt=_binop(_n('_b'),ast.BitXor(),_c(p)),generators=[ast.comprehension(target=_n('_b',ast.Store),iter=inner,ifs=[],is_async=0)])],keywords=[])
            elif a=='rev': inner=ast.Subscript(value=inner,slice=ast.Slice(lower=None,upper=None,step=_c(-1)),ctx=ast.Load())
            elif a=='rot': inner=ast.Call(func=_n('bytes'),args=[ast.GeneratorExp(elt=_binop(ast.BinOp(_n('_b'),ast.Sub(),_c(p)),ast.Mod(),_c(256)),generators=[ast.comprehension(target=_n('_b',ast.Store),iter=inner,ifs=[],is_async=0)])],keywords=[])
            else: inner=ast.Call(func=ast.Attribute(value=_call('__import__',[_c('zlib')]),attr='decompress',ctx=ast.Load()),args=[inner],keywords=[])
        inner=ast.Call(func=ast.Attribute(value=inner,attr='decode',ctx=ast.Load()),args=[_c('utf-8')],keywords=[])
        return ast.Call(func=ast.Lambda(args=ast.arguments(posonlyargs=[],args=[ast.arg(arg='_s')],kwonlyargs=[],kw_defaults=[],defaults=[]),body=inner),args=[_c(payload)],keywords=[])
    @classmethod
    def should(cls,s): return isinstance(s,str) and len(s)>=4 and s!='utf-8'

class DeadCodeFactory:
    def __init__(self,ff,tf):
        self._c=0; self._ff=ff; self._tf=tf
    def _fv(self): self._c+=1; return f'_dc{self._c}{random.randint(10,99)}'
    def false_call(self): return ast.Call(func=_n(self._ff),args=[],keywords=[])
    def true_call(self): return ast.Call(func=_n(self._tf),args=[],keywords=[])
    def dead_block(self,params):
        return [ast.If(test=self.false_call(),body=self._junk(params),orelse=[])]
    def live_junk(self,params):
        stmts=[]
        for _ in range(random.randint(1,3)):
            k=random.randint(1,3)
            if k==1 and params:
                p=random.choice(params); v=self._fv()
                stmts.append(_assign(v,_call('len',[_call('str',[_n(p)])])))
                v2=self._fv(); stmts.append(_assign(v2,_binop(_n(v),ast.BitXor(),_c(random.randint(0,255)))))
            elif k==2:
                a=self._fv(); b=self._fv()
                stmts.append(_assign(a,_binop(_c(random.randint(1,99999)),ast.BitXor(),_c(random.randint(0,255)))))
                stmts.append(_assign(b,_binop(_n(a),ast.LShift(),_c(random.randint(1,4)))))
                v3=self._fv(); stmts.append(_expr(_binop(_n(b),ast.RShift(),_c(random.randint(1,4)))))
                stmts.append(_assign(v3,_c(0)))
            else:
                v=self._fv()
                stmts.append(_assign(v,_binop(_c(random.randint(1,99999)),ast.Add(),_c(1))))
                stmts.append(_expr(_binop(_n(v),ast.Mult(),_c(1))))
        return stmts
    def opaque_true_block(self,params):
        v=self._fv(); body=[_assign(v,_binop(_c(random.randint(1,99999)),ast.BitXor(),_c(random.randint(0,255))))]
        if params:
            p=random.choice(params)
            w=self._fv(); body.append(_assign(w,_call('len',[_call('str',[_n(p)])])))
            x=self._fv(); body.append(_assign(x,_binop(_n(v),ast.BitXor(),_call('id',[_n(p)]))))
        y=self._fv(); body.append(_expr(_binop(_n(v),ast.LShift(),_c(random.randint(1,3)))))
        body.append(_assign(y,_c(0)))
        return [ast.If(test=self.true_call(),body=body,orelse=[])]
    def _junk(self,params):
        stmts=[]
        if params:
            p=random.choice(params); v=self._fv()
            stmts.append(_assign(v,_call('len',[_call('str',[_n(p)])])))
            stmts.append(ast.If(test=ast.Compare(left=_n(v),ops=[ast.Gt()],comparators=[_c(0)]),
                body=[_assign(v,_binop(_n(v),ast.Add(),_c(1))),_expr(_call('str',[_n(v)]))],orelse=[]))
            d=self._fv(); stmts.append(_assign(d,ast.Dict(keys=[_c('a'),_c('b')],values=[_c(0),_c(1)])))
            g=self._fv(); stmts.append(_assign(g,ast.Call(func=ast.Attribute(value=_n(d),attr='get',ctx=ast.Load()),
                args=[_call('str',[_n(p)]),_c(-1)],keywords=[])))
            lst=self._fv(); res=self._fv()
            stmts.append(_assign(lst,ast.ListComp(elt=_binop(_n('_i'),ast.Mult(),_c(2)),
                generators=[ast.comprehension(target=_n('_i',ast.Store),
                    iter=_call('range',[_c(random.randint(5,15))]),ifs=[],is_async=0)])))
            stmts.append(_assign(res,_call('sum',[_n(lst)])))
            stmts.append(_expr(_binop(_n(res),ast.BitXor(),_c(random.randint(0,255)))))
        else:
            v=self._fv(); stmts.append(_assign(v,_binop(_c(random.randint(1,99999)),ast.BitXor(),_c(random.randint(0,255)))))
            w=self._fv(); stmts.append(_assign(w,_binop(_n(v),ast.LShift(),_c(random.randint(1,4)))))
            stmts.append(_expr(_binop(_n(w),ast.RShift(),_c(random.randint(1,4)))))
        return stmts

class StateMachineFlattener:
    def __init__(self,seed=None):
        if seed is not None: random.seed(seed)
    def _has_yield(self,n): return any(isinstance(x,(ast.Yield,ast.YieldFrom)) for x in ast.walk(n))
    def _skip(self,n):
        if self._has_yield(n): return True
        if any(isinstance(x,(ast.For,ast.While,ast.Nonlocal,ast.Global)) for x in n.body): return True
        if len(n.body)<3: return True
        return False

    def flatten(self,fn,df):
        if self._skip(fn): return fn
        params=[a.arg for a in fn.args.args if a.arg!='self']
        blocks=[]; cur=[]
        for s in fn.body:
            if isinstance(s,ast.If):
                if cur: blocks.append(('seq',cur)); cur=[]
                blocks.append(('if',s))
            elif isinstance(s,(ast.Return,ast.Raise)):
                cur.append(s); blocks.append(('term',cur)); cur=[]
            else: cur.append(s)
        if cur: blocks.append(('seq',cur))
        if len(blocks)<2: return fn

        flat=[]
        for k,val in blocks:
            if k=='seq': flat.append({'s':val,'k':'seq'})
            elif k=='term': flat.append({'s':val,'k':'term'})
            elif k=='if':
                flat.append({'s':df.live_junk(params),'k':'live'})
                flat.append({'s':df.opaque_true_block(params),'k':'live'})
                flat.append({'s':[],'k':'if_b','t':val.test,'ti':None,'fi':None})
                for tb in self._split(val.body): flat.append(tb)
                for eb in self._split(val.orelse) if val.orelse else []: flat.append(eb)

        for i,b in enumerate(flat): b['id']=i
        for b in flat:
            if b['k']=='if_b':
                idx=flat.index(b); fnd=0
                for j in range(idx+1,len(flat)):
                    if flat[j]['k'] not in ('live','if_b'):
                        if fnd==0: b['ti']=flat[j]['id']; fnd=1
                        elif fnd==1: b['fi']=flat[j]['id']; fnd=2; break
                if b['ti'] is None: b['ti']=(idx+1)%len(flat)
                if b['fi'] is None: b['fi']=(idx+2)%len(flat)

        sv='_sv'+''.join(random.choice('abcdefghijklmnopqrstuvwxyz') for _ in range(6))
        for _ in range(random.randint(15,25)):
            fake_id=len(flat)+random.randint(100,999)
            guard=ast.BoolOp(op=ast.And(),values=[
                ast.Compare(left=_n(sv),ops=[ast.Eq()],comparators=[_c(fake_id)]), df.true_call()])
            flat.append({'s':df._junk(params),'k':'fake','fid':fake_id,'g':guard})

        total=len(flat)
        nodes=[]
        for b in flat:
            if b['k']=='fake':
                bb=list(b['s']); bb.append(_assign(sv,_c(b['fid']+1))); bb.append(ast.Continue())
                nodes.append(ast.If(test=b['g'],body=bb,orelse=[])); continue
            bid=b['id']
            if b['k']=='if_b':
                bb=[ast.If(test=b['t'],body=[_assign(sv,_c(b['ti'])),ast.Continue()],orelse=[_assign(sv,_c(b['fi'])),ast.Continue()])]
            elif b['k']=='term': bb=list(b['s'])
            elif b['k']=='live': bb=list(b['s']); bb.append(_assign(sv,_c((bid+1)%total))); bb.append(ast.Continue())
            else: bb=list(b['s']); bb.append(_assign(sv,_c((bid+1)%total))); bb.append(ast.Continue())
            nodes.append(ast.If(test=ast.Compare(left=_n(sv),ops=[ast.Eq()],comparators=[_c(bid)]),body=bb,orelse=[]))

        chain=nodes[-1]
        for n in reversed(nodes[:-1]): n.orelse=[chain]; chain=n
        cur=chain
        while cur.orelse: cur=cur.orelse[0]
        cur.orelse=[ast.Return(value=_c(None))]
        fn.body=[_assign(sv,_c(0)),ast.While(test=_c(True),body=[chain],orelse=[])]
        ast.fix_missing_locations(fn)
        return fn

    def _split(self,stmts):
        blocks=[]; cur=[]
        for s in stmts:
            if isinstance(s,ast.If):
                if cur: blocks.append({'s':cur,'k':'seq'}); cur=[]
                blocks.append({'s':[s],'k':'term'})
            elif isinstance(s,(ast.Return,ast.Raise)):
                cur.append(s); blocks.append({'s':cur,'k':'term'}); cur=[]
            else: cur.append(s)
        if cur: blocks.append({'s':cur,'k':'seq'})
        return blocks

class ApocalypseObfuscator(ast.NodeTransformer):
    def __init__(self,seed=None):
        if seed is not None: random.seed(seed)
        self._tf,self._tn=_make_true_func()
        self._ff,self._fn=_make_false_func()
        self.df=DeadCodeFactory(self._fn,self._tn)
        self.sm=StateMachineFlattener(seed=seed)

    def _vc(self,n):
        for f in n._fields:
            v=getattr(n,f,None)
            if isinstance(v,ast.AST): setattr(n,f,self.visit(v))
            elif isinstance(v,list): setattr(n,f,[self.visit(x) if isinstance(x,ast.AST) else x for x in v])
        return n

    def visit_Module(self,node):
        cleaned=[]
        for s in node.body:
            if isinstance(s,ast.FunctionDef) and (s.name.startswith('_op_t_') or s.name.startswith('_op_f_')): continue
            cleaned.append(s)
        cleaned.insert(0,self._ff); cleaned.insert(0,self._tf)
        node.body=cleaned
        nb=[]
        for s in node.body:
            vs=self.visit(s)
            if isinstance(vs,list): nb.extend(vs)
            else: nb.append(vs)
        node.body=nb
        return node

    def visit_Import(self,n): return n
    def visit_ImportFrom(self,n): return n
    def visit_Constant(self,n):
        if isinstance(n.value,str) and StringEncryptor.should(n.value): return StringEncryptor.encrypt(n.value)
        return n
    def visit_Dict(self,n):
        n.keys=[k for k in n.keys]; n.values=[self.visit(v) for v in n.values]; return n
    def visit_Attribute(self,n): return self._vc(n)
    def visit_Call(self,n): return self._vc(n)
    def visit_Assign(self,n): return self._vc(n)
    def visit_AugAssign(self,n): return self._vc(n)
    def visit_Return(self,n): return self._vc(n)
    def visit_List(self,n): return self._vc(n)
    def visit_Tuple(self,n): return self._vc(n)
    def visit_For(self,n): return self._vc(n)
    def visit_While(self,n): return self._vc(n)
    def visit_If(self,n): return self._vc(n)
    def visit_JoinedStr(self,n):
        parts=[]
        for v in n.values:
            if isinstance(v,ast.Constant) and isinstance(v.value,str):
                if StringEncryptor.should(v.value): parts.append(StringEncryptor.encrypt(v.value))
                elif v.value: parts.append(v)
            elif isinstance(v,ast.FormattedValue): parts.append(_call('str',[v.value]))
            else: parts.append(v)
        if not parts: return _c('')
        if len(parts)==1: return parts[0]
        r=parts[0]
        for p in parts[1:]: r=_binop(r,ast.Add(),p)
        return r
    def visit_Name(self,n): return n
    def visit_FunctionDef(self,n):
        if n.name.startswith('_op_t_') or n.name.startswith('_op_f_'): return n
        n=self._vc(n)
        params=[a.arg for a in n.args.args if a.arg!='self']
        nb=[]
        for s in n.body:
            nb.append(s)
            nb.extend(self.df.live_junk(params))
            if random.random()<0.6: nb.extend(self.df.dead_block(params))
        n.body=nb
        return self.sm.flatten(n,self.df)
    visit_AsyncFunctionDef=visit_FunctionDef
    def visit_arguments(self,n): return self._vc(n)

def obfuscate_file(inp,outp,seed=None):
    with open(inp,'r',encoding='utf-8') as f: src=f.read()
    tree=ast.parse(src)
    obf=ApocalypseObfuscator(seed=seed)
    tree=obf.visit(tree); ast.fix_missing_locations(tree)
    result=ast.unparse(tree)
    with open(outp,'w',encoding='utf-8') as f:
        f.write('# -*- coding: utf-8 -*-\n'); f.write(result)
