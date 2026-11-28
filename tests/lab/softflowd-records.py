"""Verify synthetic NetFlow, IPFIX and PSAMP collector datagrams from the VNET fixture."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
from ipaddress import ip_address
from pathlib import Path
from struct import unpack_from
import json,sys


def datagrams(path):
    data=path.read_bytes()
    pos=0
    while pos<len(data):
        size,=unpack_from('!I',data,pos)
        assert 4<=size<=65507 and pos+4+size<=len(data)
        yield data[pos+4:pos+4+size]
        pos+=4+size


def read_fixed(path,version):
    rows=[]
    pos=24 if version==5 else 16
    for packet in datagrams(path):
        v,count=unpack_from('!HH',packet)
        assert v==version and len(packet)==pos+48*count and 0<count<256
        for offset in range(pos,len(packet),48):
            src,dst=map(str,(ip_address(packet[offset:offset+4]),ip_address(packet[offset+4:offset+8])))
            inp,out,packets,octets=unpack_from('!HHII',packet,offset+12)
            sport,dport=unpack_from('!HH',packet,offset+32)
            rows.append(dict(source=src,destination=dst,input=inp,output=out,packets=packets,bytes=octets,src_port=sport,dst_port=dport))
    return rows


def read_template(path,version):
    templates={}
    summary=[]
    for packet in datagrams(path):
        v,size=unpack_from('!HH',packet)
        assert v==version and (v!=10 or size==len(packet))
        offset=16 if v==10 else 20
        while offset<len(packet):
            setid,sz=unpack_from('!HH',packet,offset)
            assert 4<=sz<=len(packet)-offset
            fields=packet[offset+4:offset+sz]
            offset+=sz
            if setid in (0,2):
                pos=0
                while pos+4<=len(fields):
                    tid,count=unpack_from('!HH',fields,pos)
                    pos+=4
                    assert tid>=256 and 0<count<=128
                    keys=[]
                    for _ in range(count):
                        key,length=unpack_from('!HH',fields,pos)
                        pos+=4;enterprise=0
                        if v==10 and key&0x8000:
                            enterprise,=unpack_from('!I',fields,pos)
                            pos+=4;key&=0x7fff
                        assert 0<length<65535
                        keys.append((key,enterprise,length))
                    templates[tid]=keys
            elif setid in templates:
                schema=templates[setid]
                width=sum(x[2] for x in schema)
                for start in range(0,len(fields)-width+1,width):
                    record={}; pos=start
                    for key,enterprise,length in schema:
                        record[key,enterprise]=fields[pos:pos+length];pos+=length
                    if (315,0) in record:
                        payload=record[315,0]
                        # PSAMP dataLinkFrameSection starts at the captured Ethernet header.
                        if payload[12:14]==b'\x08\x00' and payload[23]==17:
                            ihl=(payload[14]&15)*4
                            if len(payload)>=14+ihl+4:
                                a,b=unpack_from('!HH',payload,14+ihl)
                                summary.append({'source':str(ip_address(payload[26:30])),'src_port':a,'dst_port':b,'format':'sample'})
                    elif (8,0) in record or (27,0) in record:
                        ipkey=8 if (8,0) in record else 27
                        summary.append({'source':str(ip_address(record[ipkey,0])),
                            'destination':str(ip_address(record[12 if ipkey==8 else 28,0])),
                            'src_port':int.from_bytes(record.get((7,0),b''),'big'),
                            'dst_port':int.from_bytes(record.get((11,0),b''),'big'),
                            'biflow':any(ent==29305 for _,ent in record),
                            'interface':int.from_bytes(record.get((10,0),b''),'big')})
    return summary


def includes(rows,host,port):
    return any((r.get('source')==host or r.get('destination')==host) and port in (r['src_port'],r['dst_port']) for r in rows)


def check(directory):
    report={}
    for path in sorted(directory.glob('v*.bin')):
        label=path.stem
        if label in ('v5','v1'):
            rows=read_fixed(path,int(label[1:]))
        else:
            rows=read_template(path,9 if label=='v9' else 10)
        assert includes(rows,'192.0.2.2',31001),(label,rows[:3])
        assert not includes(rows,'203.0.113.2',31003)
        if label=='v5':
            assert includes(rows,'198.51.100.2',31002)
            for port,idx in [(31001,1),(31002,2)]:
                assert any(r['dst_port']==port and r['input']==idx and r['output']==idx and r['packets']>1 and r['bytes']>=r['packets']*28 for r in rows)
        if label=='v10':
            assert includes(rows,'2001:db8:1::2',31011) and any(r['biflow'] for r in rows)
        report[label]={'records':len(rows),'datagrams':sum(1 for _ in datagrams(path)),
            'selected_examples':[r for r in rows if {r['src_port'],r['dst_port']}&{31001,31002,31011}][:3]}
    assert 'v5' in report
    return report


if __name__=='__main__':
    print(json.dumps(check(Path(sys.argv[1])),indent=2))
