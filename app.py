import ipaddress
import re
import json

# First-match ACL, IPv4, exact TCP/UDP destination ports.
def synthesize(text):
    rules = []
    for line in text.splitlines():
        if not line.strip(): continue
        m = re.fullmatch(r'(allow|deny)\s+(tcp|udp)\s+from\s+(\S+)\s+to\s+(\S+)\s+port\s+(\d+)', line.strip(), re.I)
        if not m: raise ValueError('Format tidak dikenali: '+line)
        action, protocol, src, dst, port = m.groups()
        src, dst = [ipaddress.IPv4Network(x, strict=False) for x in (src,dst)]
        port = int(port)
        if not 1 <= port <= 65535: raise ValueError('Port harus 1–65535')
        rules.append(dict(action=action.upper(), protocol=protocol.upper(), src=str(src), dst=str(dst), port=port))
    if not rules: raise ValueError('Masukkan minimal satu aturan')
    return rules

def analyze(rules):
    findings=[]
    for j,b in enumerate(rules):
        for i,a in enumerate(rules[:j]):
            if (a['protocol'],a['port']) != (b['protocol'],b['port']): continue
            s,t,u,v = [ipaddress.IPv4Network(x) for x in (a['src'],a['dst'],b['src'],b['dst'])]
            if not (s.overlaps(u) and t.overlaps(v)): continue
            covered=u.subnet_of(s) and v.subnet_of(t)
            same=a['action']==b['action']
            kind=('Redundancy candidate' if same else 'Shadowing') if covered else ('Same-action overlap' if same else 'Potential conflict')
            findings.append(dict(earlier=i+1,later=j+1,type=kind))
    return findings

EXAMPLES={
'No overlap':'allow tcp from 192.0.2.0/24 to 198.51.100.1 port 80\ndeny tcp from 192.0.2.0/24 to 198.51.100.1 port 443',
'Same-action overlap':'allow tcp from 192.0.2.0/25 to 198.51.100.1 port 80\nallow tcp from 192.0.2.0/24 to 198.51.100.1 port 80',
'Potential conflict':'allow tcp from 192.0.2.0/25 to 198.51.100.1 port 80\ndeny tcp from 192.0.2.0/24 to 198.51.100.1 port 80',
'Shadowing':'allow tcp from 192.0.2.0/24 to 198.51.100.1 port 80\ndeny tcp from 192.0.2.10 to 198.51.100.1 port 80',
'Redundancy candidate':'allow tcp from 192.0.2.0/24 to 198.51.100.1 port 80\nallow tcp from 192.0.2.10 to 198.51.100.1 port 80'}

def main():
    import streamlit as st
    st.set_page_config(page_title='T08 ACL Analyzer')
    st.title('T08: ACL Synthesis & Conflict Detection')
    st.caption('Offline prototype • First-match • IPv4 • Rule-based synthesis (not AI)')
    choice=st.selectbox('Skenario',list(EXAMPLES))
    policy=st.text_area('Kebijakan jaringan (format terkontrol)',EXAMPLES[choice],key=choice,height=150)
    if st.button('Generate & Analyze'):
        try:
            rules=synthesize(policy); findings=analyze(rules)
            st.subheader('Generated ACL'); st.table(rules)
            st.download_button('Export JSON',json.dumps(rules,indent=2),'rules.json')
            st.subheader('Pairwise findings')
            if findings: st.table(findings)
            else: st.success('Tidak ada overlap antar pasangan aturan.')
        except ValueError as e: st.error(str(e))
    st.caption('Analisis pasangan saja; tidak memeriksa gabungan beberapa aturan, tidak menerapkan ACL pada jaringan.')
if __name__=='__main__': main()
