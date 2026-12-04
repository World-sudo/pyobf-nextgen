import ast
import random
from typing import Optional, Callable

def _n(id_: str, ctx: Callable = ast.Load) -> ast.Name:
    return ast.Name(id=id_, ctx=ctx())

def _c(v) -> ast.Constant:
    return ast.Constant(value=v)

def _bop(op, values: list) -> ast.BoolOp:
    return ast.BoolOp(op=op(), values=values)

_T = [

    "({v}**3-{v})%3==0",
    "({v}**5-{v})%5==0",
    "({v}**7-{v})%7==0",
    "({v}**11-{v})%11==0",
    "({v}**13-{v})%13==0",
    "({v}**17-{v})%17==0",
    "({v}**19-{v})%19==0",
    "({v}**23-{v})%23==0",

    "{v}*{v}%4!=2",
    "{v}*{v}%3!=2",
    "{v}*{v}%5!=2 and {v}*{v}%5!=3",
    "{v}*{v}%7 not in (3,5,6)",
    "{v}*{v}%8 not in (2,3,5,6,7)",

    "({v}*({v}+1))%2==0",
    "({v}*({v}+1)*({v}+2))%3==0",
    "({v}*({v}+1)*({v}+2)*({v}+3))%8==0",
    "({v}*({v}+1)*({v}+2)*({v}+3)*({v}+4))%30==0",
    "({v}*({v}+1)*({v}+2)*({v}+3)*({v}+4)*({v}+5))%144==0",

    "(({v}%2)**2+(({v}+1)%2)**2)==1",
    "(({v}%2)+(({v}+1)%2))==1",

    "(({v}+1)*({v}+2)-{v}*({v}+3))==2",
    "(({v}+2)*({v}+3)-{v}*({v}+5))==6",
    "(({v}+1)*({v}+3)-{v}*({v}+4))==3",
    "(({v}-1)*({v}+1))=={v}*{v}-1",
    "({v}+1)**3=={v}**3+3*{v}**2+3*{v}+1",
    "({v}+1)**4-{v}**4==4*{v}**3+6*{v}**2+4*{v}+1",
    "({v}+2)**4-({v}+1)**4==4*{v}**3+18*{v}**2+28*{v}+15",
    "({v}+3)**3-{v}**3==9*{v}**2+27*{v}+27",
    "(({v}+2)**3-({v}+1)**3)==3*{v}**2+9*{v}+7",
    "(({v}+3)**2-({v}+2)**2)==2*{v}+5",
    "({v}+4)**2-({v}+3)**2==2*{v}+7",
    "({v}+5)**2-{v}**2==10*{v}+25",

    "({v}*({v}+1)//2)*2=={v}*({v}+1)",
    "({v}*({v}+1)*(2*{v}+1))%6==0",

    "abs({v}*{v})=={v}*{v}",
    "pow({v},4,10) in (0,1,5,6)",
    "pow({v},2,4) in (0,1)",
    "pow({v},2,8) in (0,1,4)",

    "({v}**2+{v})%2==0",
    "({v}+{v})%2==0",
    "({v}*{v}*{v})%2=={v}%2",

    "abs({v})>=0",
    "({v}**2)>=0",
    ("{v}**2+1>=1", "({v}**2+1)>=1"),

    "int({v}!=0) in (0,1)",
    "max({v},{v}+1)=={v}+1",
    "min({v},{v}-1)=={v}-1",
    "({v}**4)%10 in (0,1,5,6)",

    "({v}*({v}+2))+1==({v}+1)**2",

    "({v}**2-({v}-1)**2)==2*{v}-1",
    "({v}+2)*(3*{v}+1)-{v}*(3*{v}+7)==2",

    "({v}**2)%({v}+1)=={v}%({v}+1)" if False else "({v}*{v})>=0",
    "len(str({v}))>=1",
]

_T = [t if isinstance(t, str) else t[1] for t in _T]

_F = [

    "{v}*{v}%4==2",
    "{v}*{v}%3==2",
    "{v}*{v}%5==2",
    "{v}*{v}%5==3",
    "{v}*{v}%8==2",
    "{v}*{v}%8==3",
    "{v}*{v}%8==5",
    "{v}*{v}%8==6",
    "{v}*{v}%8==7",
    "{v}*{v}%7==3",
    "{v}*{v}%7==5",
    "{v}*{v}%7==6",

    "({v}*{v}+{v})%2==1",
    "(({v}%2)**2+(({v}+1)%2)**2)==0",
    "({v}*({v}+1))%2==1",
    "({v}+{v})%2==1",

    "({v}**3-{v})%3!=0",
    "({v}**5-{v})%5!=0",
    "({v}**7-{v})%7!=0",
    "({v}**11-{v})%11!=0",
    "({v}**13-{v})%13!=0",

    "(({v}+1)*({v}+2)-{v}*({v}+3))!=2",
    "({v}*{v}+1)<=0",
    "({v}*({v}+1)*({v}+2))%3!=0",

    "pow({v},2,3)==2",
    "pow({v},2,5) in (2,3)",
    "pow({v},2,7) in (3,5,6)",

    "({v}*{v}*{v}*{v})<0",
    "({v}**2+({v}+1)**2)==0",
    "max({v},{v}-5)<{v}-5",
    "min({v},{v}+5)>{v}+5",

    "abs({v})<0",
    "({v}*{v}+1)<0",
]

_ZERO = [
    "({v}*{v}+{v})%2",
    "(({v}%2)**2+(({v}+1)%2)**2)-1",
    "({v}*({v}+1))%2",
    "abs({v}*{v})-{v}*{v}",
    "({v}*({v}+1)*({v}+2))%3",
    "(({v}+1)*({v}+2)-{v}*({v}+3))-2",
    "min({v},{v}+1)-{v}",
    "max({v},{v}-1)-{v}",
    "int({v}=={v})-1",
    "(({v}+1)%2)*({v}%2)",
    "({v}>>1<<1)-({v}&~1)",
]

_ONE = [
    "(({v}%2)**2+(({v}+1)%2)**2)",
    "(({v}+1)*({v}+2)-{v}*({v}+3))//2",
    "1+({v}*{v}+{v})%2",
    "abs({v})+1-abs({v})",
    "len([{v}])-len([])",
    "max({v}%2,({v}+1)%2)",
    "int({v}!=0) or int({v}==0)",
]

def _build(template: str, var: str) -> ast.expr:
    try:
        return ast.parse(template.format(v=var), mode='eval').body
    except SyntaxError:
        return ast.Compare(left=_n(var), ops=[ast.Eq()], comparators=[_n(var)])

class OpaquePredicateEngine:

    def __init__(self, seed: Optional[int] = None):
        self._rng = random.Random(seed)

    def always_true(self, var: str = 'v') -> ast.expr:
        return _build(self._rng.choice(_T), var)

    def always_false(self, var: str = 'v') -> ast.expr:
        return _build(self._rng.choice(_F), var)

    def opaque_zero(self, var: str = 'v') -> ast.expr:
        return _build(self._rng.choice(_ZERO), var)

    def opaque_one(self, var: str = 'v') -> ast.expr:
        return _build(self._rng.choice(_ONE), var)

    @staticmethod
    def replace_name(node: ast.AST, old: str, new_expr: ast.expr) -> None:
        for child in ast.walk(node):
            for field, value in ast.iter_fields(child):
                if isinstance(value, ast.Name) and value.id == old:
                    setattr(child, field, new_expr)
                elif isinstance(value, list):
                    for i, item in enumerate(value):
                        if isinstance(item, ast.Name) and item.id == old:
                            value[i] = new_expr
