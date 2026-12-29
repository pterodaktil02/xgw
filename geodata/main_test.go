package main

import (
 "encoding/binary"
 "net/netip"
 "os"
 "path/filepath"
 "testing"
)
func v(n uint64)[]byte{return binary.AppendUvarint(nil,n)}
func msg(n uint64,b []byte)[]byte{out:=v(n<<3|2);out=append(out,v(uint64(len(b)))...);return append(out,b...)}
func scalar(n,x uint64)[]byte{return append(v(n<<3),v(x)...)}
func join(b ...[]byte)[]byte{var out []byte;for _,p:=range b{out=append(out,p...)};return out}
func site(typ uint64,value string,attrs ...string)[]byte{
 data:=join(scalar(1,typ),msg(2,[]byte(value)))
 for _,a:=range attrs{data=append(data,msg(3,msg(1,[]byte(a)))...)}
 return msg(2,data)
}
func cidr(value string)[]byte{
 p:=netip.MustParsePrefix(value)
 return msg(2,join(msg(1,p.Addr().AsSlice()),scalar(2,uint64(p.Bits()))))
}
func category(code string,rows ...[]byte)[]byte{return msg(1,join(msg(1,[]byte(code)),join(rows...)))}
func TestIndexRealNames(t *testing.T){
 for _,tc:=range []struct{kind,code string;record []byte}{{"geoip","IN-CN@CMCC",cidr("203.0.113.0/24")},{"geosite","BYTEDANCE-AI-!CN",site(2,"example.org")}}{
  b:=category(tc.code,tc.record);idx,e:=buildIndex(b,tc.kind);if e!=nil{t.Fatal(e)}
  if len(idx.Categories)!=1||idx.Categories[0].Count!=1{t.Fatal(idx)}
  path:=filepath.Join(t.TempDir(),"a.idx")
  if e=storeIndex(path,idx);e!=nil{t.Fatal(e)}
  got,e:=loadIndex(path,tc.kind,idx.SHA,len(b));if e!=nil||got.Categories[0]!=idx.Categories[0]{t.Fatal(got,e)}
  if _,e=loadIndex(path,tc.kind,"bad",len(b));e==nil{t.Fatal("stale index accepted")}
  q:=Request{Action:"records",Category:idx.Categories[0].Code,Limit:1}
  if tc.kind=="geoip"{q.Category="!"+q.Category}
  p,e:=query(b,idx,q);if e!=nil||p.Total!=1{t.Fatal(p,e)}
 }
}
func TestDomainSemantics(t *testing.T){
 b:=join(category("A",site(2,"example.org","cn"),site(3,"exact.test"),site(0,"keyword"),site(1,`^www\.regex\.test$`)),category("B",site(3,"example.org")))
 idx,e:=buildIndex(b,"geosite");if e!=nil{t.Fatal(e)}
 for _,tc:=range []struct{host string;want int}{{"sub.example.org",1},{"example.org",2},{"notexample.org",0},{"sub.exact.test",0},{"mykeyword.test",1},{"www.regex.test",1},{"www.regex.test.bad",0}}{
  r,e:=query(b,idx,Request{Action:"reverse",Match:tc.host,Limit:50});if e!=nil||r.Total!=tc.want{t.Fatal(tc,r,e)}
 }
 r,e:=query(b,idx,Request{Action:"records",Category:"a@cn",Limit:50})
 if e!=nil||r.Total!=1||(*r.Attributes)[0]!="cn"{t.Fatal(r,e)}
 r,e=query(b,idx,Request{Action:"records",Category:"a",Offset:2,Limit:1})
 if e!=nil||r.Total!=4||r.Items.([]Row)[0].Value!="keyword"{t.Fatal(r,e)}
}
func TestIPSemantics(t *testing.T){
 b:=join(category("A",cidr("203.0.113.0/24"),cidr("2001:db8::/32")),category("B",cidr("198.51.100.0/24")))
 idx,e:=buildIndex(b,"geoip");if e!=nil{t.Fatal(e)}
 for _,tc:=range []struct{address string;want int}{{"203.0.113.255",1},{"203.0.114.1",0},{"2001:db8::1",1}}{
  r,e:=query(b,idx,Request{Action:"reverse",Match:tc.address,Limit:50});if e!=nil||r.Total!=tc.want{t.Fatal(tc,r,e)}
 }
 r,e:=query(b,idx,Request{Action:"records",Category:"!a",Offset:1,Limit:1})
 if e!=nil||r.Total!=2||!*r.Inverse||r.Items.([]Row)[0].Value!="2001:db8::/32"{t.Fatal(r,e)}
}
func TestMalformed(t *testing.T){
 for _,b:=range [][]byte{{0x0a,0xff},{0},{0x0a,0x04,0x0a,0x01,'A'},{0x0a,0x02,0x12,0xff}}{if _,e:=buildIndex(b,"geoip");e==nil{t.Fatal("accepted",b)}}
}
func BenchmarkIndex(b *testing.B){
 // Explicit opt-in real file; generated fixture otherwise.
 kind:=os.Getenv("XGW_BENCH_KIND");if kind==""{kind="geoip"}
 var data []byte
 if path:=os.Getenv("XGW_BENCH_DAT");path!=""{var e error;data,e=os.ReadFile(path);if e!=nil{b.Fatal(e)}}else{
  rows:=make([][]byte,500000)
  for i:=range rows{rows[i]=cidr("203.0.113.0/24")};data=category("A",rows...)
 }
 b.SetBytes(int64(len(data)));b.ResetTimer()
 for i:=0;i<b.N;i++{if _,e:=buildIndex(data,kind);e!=nil{b.Fatal(e)}}
}
