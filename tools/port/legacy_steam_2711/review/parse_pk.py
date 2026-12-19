import re,sys,hashlib,json
def parse(path):
    src=open(path,encoding='utf-8').read()
    arrs={}
    for name,body in re.findall(r'static readonly byte\[\] (\w+)\s*=\s*\{([^}]*)\}',src):
        arrs[name]=bytes(int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+',body))
    sites=[]
    for m in re.finditer(r'new Site\s*\{(.*?)\},?\s*(//.*)?$',src,re.M):
        b=m.group(1)
        d={}
        n=re.search(r'Name\s*=\s*"([^"]+)"',b); d['name']=n.group(1)
        for k in ('Rva','Back','Alt'):
            x=re.search(k+r'\s*=\s*(0x[0-9A-Fa-f]+)',b); d[k]=int(x.group(1),16) if x else 0
        o=re.search(r'Orig\s*=\s*new byte\[\]\s*\{([^}]*)\}',b)
        d['Orig']=bytes(int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+',o.group(1))) if o else b''
        c=re.search(r'Code\s*=\s*(\w+)',b); d['Code']=c.group(1) if c else None
        l=re.search(r'Len\s*=\s*(\d+)',b); d['Len']=int(l.group(1)) if l else None
        d['codeb']=arrs.get(d['Code'])
        sites.append(d)
    return sites,arrs
if __name__=='__main__':
    for p in sys.argv[1:]:
        s,a=parse(p); print(p,len(s),len(a))
