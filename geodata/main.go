// xgw-geodata is a read-only native GeoIP/GeoSite reader and persistent indexer.
// The manager owns immutable generations; no networking or RouterOS access.
package main

import (
 "crypto/sha256"
 "encoding/binary"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net/netip"
 "os"
 "path/filepath"
 "regexp"
 "sort"
 "strings"
 "syscall"
 "time"
 "unicode"
 "unicode/utf8"
)

const maxData = 128 << 20
const maxIndex = 8 << 20
const schema = 1
const maxCategories = 12000
const maxText = 8192

type field struct { num, wire, start, end int; scalar uint64 }
func next(b []byte, p *int) (field, error) {
 var f field
 key, n := binary.Uvarint(b[*p:])
 if n <= 0 || key>>3 == 0 || key>>3 > (1<<29)-1 { return f, errors.New("invalid protobuf tag") }
 *p += n
 f.num, f.wire = int(key>>3), int(key&7)
 switch f.wire {
 case 0:
  f.scalar,n = binary.Uvarint(b[*p:])
  if n <= 0 { return f,errors.New("invalid varint") }
  *p += n
  return f,nil
 case 1: n=8
 case 5: n=4
 case 2:
  size, k := binary.Uvarint(b[*p:])
  if k<=0 { return f,errors.New("invalid field length") }
  *p += k
  if size>uint64(len(b)-*p) { return f, errors.New("truncated message") }
  n=int(size)
 default: return f,errors.New("unsupported protobuf wire type")
 }
 if n>len(b)-*p { return f,errors.New("truncated field") }
 f.start=*p; *p+=n; f.end=*p
 return f,nil
}

type Category struct {
 Code string `json:"code"`
 Start int `json:"start"`
 End int `json:"end"`
 Count int `json:"count"`
 Reverse bool `json:"reverse"`
}
type Index struct {
 Schema int `json:"schema"`
 Kind string `json:"kind"`
 SHA string `json:"sha256"`
 Size int `json:"size"`
 Categories []Category `json:"categories"`
}
type Info struct { Code string `json:"code"`; Count int `json:"count"`; Reverse bool `json:"reverse"` }
func (c Category) info() Info { return Info{c.Code,c.Count,c.Reverse} }
func validKind(s string) bool { return s=="geoip" || s=="geosite" }
// Codes are data, not file paths. Xray accepts real codes containing !/@ etc.
func nameOK(s string) bool {
 if len(s)==0 || len(s)>512 || !utf8.ValidString(s) { return false }
 for _,r:= range s { if unicode.IsControl(r)||unicode.IsSpace(r) { return false } }
 return true
}
func readText(b []byte, max int) (string,error) {
 if len(b)==0||len(b)>max||!utf8.Valid(b) { return "",errors.New("invalid text field") }
 return string(b),nil
}
func mapping(path string) ([]byte,func(),error) {
 f,e:=os.Open(path); if e!=nil{return nil,nil,e}
 defer f.Close()
 st,e:=f.Stat();if e!=nil{return nil,nil,e}
 if !st.Mode().IsRegular()||st.Size()<1||st.Size()>maxData{return nil,nil,errors.New("invalid database size")}
 b,e:=syscall.Mmap(int(f.Fd()),0,int(st.Size()),syscall.PROT_READ,syscall.MAP_SHARED)
 if e!=nil{return nil,nil,e}
 return b,func(){_ = syscall.Munmap(b)},nil
}
func buildIndex(b []byte,kind string) (Index,error) {
 idx:=Index{Schema:schema,Kind:kind,Size:len(b),Categories:[]Category{}}
 if !validKind(kind){return idx,errors.New("invalid kind")}
 seen:=map[string]bool{}
 for p:=0;p<len(b); {
  f,e:=next(b,&p);if e!=nil{return idx,e}
  if f.num!=1||f.wire!=2{continue}
  c:=Category{Start:f.start,End:f.end}
  slice:=b[f.start:f.end]
  // Scan only the outer record tags and lengths, never decode record bodies.
  for q:=0;q<len(slice);{
   x,e:=next(slice,&q);if e!=nil{return idx,e}
   if x.num==1&&x.wire==2 { c.Code,e=readText(slice[x.start:x.end],512);if e!=nil{return idx,e};c.Code=strings.ToLower(c.Code) }
   if x.num==2&&x.wire==2 {c.Count++}
   if kind=="geoip"&&x.num==3&&x.wire==0 {c.Reverse=x.scalar!=0}
  }
  if !nameOK(c.Code)||seen[c.Code]||len(idx.Categories)>=maxCategories{return idx,fmt.Errorf("invalid or duplicate category %q",c.Code)}
  seen[c.Code]=true;idx.Categories=append(idx.Categories,c)
 }
 if len(idx.Categories)==0{return idx,errors.New("empty database")}
 sort.Slice(idx.Categories,func(i,j int)bool{return idx.Categories[i].Code<idx.Categories[j].Code})
 hash:=sha256.Sum256(b);idx.SHA=hex.EncodeToString(hash[:])
 return idx,nil
}
func storeIndex(path string,idx Index) error {
 data,e:=json.Marshal(idx);if e!=nil{return e}
 if len(data)>maxIndex{return errors.New("index too large")}
 dir:=filepath.Dir(path)
 f,e:=os.CreateTemp(dir,".xgw-index-");if e!=nil{return e}
 tmp:=f.Name();defer os.Remove(tmp)
 if e=f.Chmod(0644);e==nil{_,e=f.Write(data)}
 if e==nil{e=f.Sync()};ce:=f.Close();if e==nil{e=ce};if e!=nil{return e}
 if e=os.Rename(tmp,path);e!=nil{return e}
 d,e:=os.Open(dir);if e!=nil{return e};defer d.Close();return d.Sync()
}
func loadIndex(path,kind,sha string,size int) (Index,error) {
 var idx Index
 f,e:=os.Open(path);if e!=nil{return idx,e};defer f.Close()
 b,e:=io.ReadAll(io.LimitReader(f,maxIndex+1));if e!=nil{return idx,e}
 if len(b)>maxIndex{return idx,errors.New("index too big")}
 if e=json.Unmarshal(b,&idx);e!=nil{return idx,e}
 if idx.Schema!=schema||idx.Kind!=kind||idx.SHA!=sha||idx.Size!=size||len(idx.Categories)==0||len(idx.Categories)>maxCategories{return idx,errors.New("index does not match active asset")}
 prev:=""
 for _,c:=range idx.Categories {
  if !nameOK(c.Code)||c.Code<=prev||c.Start<0||c.End<=c.Start||c.End>size||c.Count<0||c.Count>c.End-c.Start{return idx,errors.New("invalid index bounds")}
  prev=c.Code
 }
 return idx,nil
}

type Row struct { Type string `json:"type"`; Value string `json:"value"`; Attributes []string `json:"attributes,omitempty"` }
type Request struct { Action string `json:"action"`; Query string `json:"query"`; Match string `json:"match"`; Category string `json:"category"`; Offset int `json:"offset"`; Limit int `json:"limit"`; All bool `json:"all"` }
type Page struct { Items any `json:"items"`; Total int `json:"total"`; Offset int `json:"offset"`; Limit int `json:"limit"`; Category *Info `json:"category,omitempty"`; Attributes *[]string `json:"attributes,omitempty"`; Selector string `json:"selector,omitempty"`; Inverse *bool `json:"inverse,omitempty"` }

func parseCategory(raw,kind string)(string,[]string,bool,error){
 raw=strings.ToLower(raw);code:=raw;attrs:=[]string{};inverse:=false
 if kind=="geoip" { inverse=strings.HasPrefix(code,"!"); if inverse {code=code[1:]} } else {
  parts:=strings.Split(raw,"@");code=parts[0];attrs=parts[1:]
 }
 if !nameOK(code)||len(attrs)>8{return "",nil,false,errors.New("invalid selector")}
 for _,a:=range attrs {if !nameOK(a)||strings.Contains(a,"@"){return "",nil,false,errors.New("invalid attribute")}}
 return code,attrs,inverse,nil
}
func decodeSite(b []byte)(Row,error){
 row:=Row{Attributes:[]string{}};typ:=uint64(0)
 for p:=0;p<len(b);{
  f,e:=next(b,&p);if e!=nil{return row,e}
  switch{
  case f.num==1&&f.wire==0:typ=f.scalar
  case f.num==2&&f.wire==2:row.Value,e=readText(b[f.start:f.end],maxText);if e!=nil{return row,e}
  case f.num==3&&f.wire==2:
   sub:=b[f.start:f.end];key:=""
   for q:=0;q<len(sub);{a,e:=next(sub,&q);if e!=nil{return row,e};if a.num==1&&a.wire==2{key,e=readText(sub[a.start:a.end],512);if e!=nil{return row,e}}}
   if key!=""{if len(row.Attributes)>=64{return row,errors.New("too many attributes")};row.Attributes=append(row.Attributes,strings.ToLower(key))}
  }
 }
 types:=[4]string{"keyword","regexp","domain","full"}
 if typ>=4||row.Value==""{return row,errors.New("invalid domain record")}
 row.Type=types[typ];return row,nil
}
func decodeIP(b []byte)(netip.Prefix,error){
 var addr netip.Addr;var prefix uint64
 for p:=0;p<len(b);{
  f,e:=next(b,&p);if e!=nil{return netip.Prefix{},e}
  if f.num==1&&f.wire==2{var ok bool;addr,ok=netip.AddrFromSlice(b[f.start:f.end]);if !ok{return netip.Prefix{},errors.New("invalid IP address")}}
  if f.num==2&&f.wire==0{prefix=f.scalar}
 }
 if !addr.IsValid()||prefix>uint64(addr.BitLen()){return netip.Prefix{},errors.New("invalid prefix")}
 return netip.PrefixFrom(addr,int(prefix)).Masked(),nil
}
type matcher struct { host string; ip netip.Addr; regex map[string]*regexp.Regexp }
func (m *matcher) domain(row Row)(bool,error){
 v:=strings.ToLower(row.Value)
 switch row.Type{
 case "full":return m.host==v,nil
 case "domain":return m.host==v||strings.HasSuffix(m.host,"."+v),nil
 case "keyword":return strings.Contains(m.host,v),nil
 case "regexp":
  r:=m.regex[row.Value]
  if r==nil{var e error;r,e=regexp.Compile(row.Value);if e!=nil{return false,e};if len(m.regex)>=128{clear(m.regex)};m.regex[row.Value]=r}
  return r.MatchString(m.host),nil
 }
 return false,errors.New("invalid domain type")
}
func matchesAttrs(row Row,attrs []string)bool {
 for _,a:=range attrs{found:=false;for _,v:=range row.Attributes{if a==v{found=true;break}};if !found{return false}}
 return true
}
func walk(b []byte,c Category,fn func([]byte)(bool,error))error{
 x:=b[c.Start:c.End]
 for p:=0;p<len(x);{
  f,e:=next(x,&p);if e!=nil{return e}
  if f.num==2&&f.wire==2{done,e:=fn(x[f.start:f.end]);if e!=nil{return e};if done{return nil}}
 }
 return nil
}
func query(b []byte,idx Index,r Request)(Page,error){
 page:=Page{Offset:r.Offset,Limit:r.Limit}
 if r.Offset<0||r.Offset>10000000||r.Limit<1||r.Limit>100{return page,errors.New("invalid pagination")}
 if r.All && r.Action!="reverse"{return page,errors.New("invalid all flag")}
 m:=matcher{host:strings.ToLower(r.Match),regex:map[string]*regexp.Regexp{}}
 if idx.Kind=="geoip"&&r.Match!=""{var e error;m.ip,e=netip.ParseAddr(r.Match);if e!=nil{return page,e}}
 if r.Action=="categories"||r.Action=="reverse"{
  list:=[]Info{}
  if r.Action=="reverse"&&r.Match==""{return page,errors.New("match is required")}
  for _,c:=range idx.Categories{
   if !strings.Contains(c.Code,r.Query){continue}
   found:=r.Action=="categories"
   if !found{
    e:=walk(b,c,func(raw []byte)(bool,error){
     if idx.Kind=="geoip"{p,e:=decodeIP(raw);if e!=nil{return false,e};found=p.Contains(m.ip)}else{
      row,e:=decodeSite(raw);if e!=nil{return false,e};found,e=m.domain(row);if e!=nil{return false,e}
     }
     return found,nil
    });if e!=nil{return page,e}
   }
   if found{if r.All || (page.Total>=r.Offset&&page.Total<r.Offset+r.Limit){list=append(list,c.info())};page.Total++}
  }
  page.Items=list;return page,nil
 }
 if r.Action!="records"{return page,errors.New("unknown action")}
 code,attrs,inverse,e:=parseCategory(r.Category,idx.Kind);if e!=nil{return page,e}
 i:=sort.Search(len(idx.Categories),func(i int)bool{return idx.Categories[i].Code>=code})
 if i==len(idx.Categories)||idx.Categories[i].Code!=code{return page,errors.New("category not found")}
 c:=idx.Categories[i];info:=c.info();page.Category=&info;page.Selector=r.Category;page.Inverse=&inverse
 rows:=[]Row{};attrList:=[]string{};available:=map[string]bool{}
 fast:=idx.Kind=="geoip"&&r.Query==""&&r.Match==""
 e=walk(b,c,func(raw []byte)(bool,error){
  if fast && page.Total<r.Offset{page.Total++;return false,nil}
  if fast && page.Total>=r.Offset+r.Limit{return true,nil}
  var row Row;visible:=false
  if idx.Kind=="geoip"{
   p,e:=decodeIP(raw);if e!=nil{return false,e}
   row=Row{Type:"cidr",Value:p.String()};visible=strings.Contains(row.Value,r.Query)&&(!m.ip.IsValid()||p.Contains(m.ip))
  }else{
   var e error;row,e=decodeSite(raw);if e!=nil{return false,e}
   textMatch:=strings.Contains(strings.ToLower(row.Value),r.Query)
   for _,a:=range row.Attributes{available[a]=true;textMatch=textMatch||strings.Contains(a,r.Query)}
   if len(available)>512{return false,errors.New("too many category attributes")}
   visible=matchesAttrs(row,attrs)&&textMatch
   if visible&&r.Match!=""{visible,e=m.domain(row);if e!=nil{return false,e}}
  }
  if visible{if page.Total>=r.Offset&&page.Total<r.Offset+r.Limit{rows=append(rows,row)};page.Total++}
  return false,nil
 });if e!=nil{return page,e}
 if fast{page.Total=c.Count}
 for a:=range available{attrList=append(attrList,a)};sort.Strings(attrList)
 page.Items=rows;page.Attributes=&attrList;return page,nil
}

func run(args []string)error{
 if len(args)<4||!validKind(args[1]){return errors.New("usage: xgw-geodata index KIND DAT IDX | query KIND DAT IDX SHA256")}
 action,kind,dat,idxPath:=args[0],args[1],args[2],args[3]
 start:=time.Now()
 b,close,e:=mapping(dat);if e!=nil{return e};defer close()
 if action=="index"&&len(args)==4{
  idx,e:=buildIndex(b,kind);if e!=nil{return e}
  if e=storeIndex(idxPath,idx);e!=nil{return e}
  fmt.Fprintf(os.Stderr,"XGW GEO INDEX: %s, %d categories, %.2f MiB, %.3fs\n",kind,len(idx.Categories),float64(len(b))/(1<<20),time.Since(start).Seconds())
  return nil
 }
 if action=="query"&&len(args)==5{
  idx,e:=loadIndex(idxPath,kind,args[4],len(b));if e!=nil{return e}
  var req Request
  d:=json.NewDecoder(io.LimitReader(os.Stdin,16385));d.DisallowUnknownFields()
  if e=d.Decode(&req);e!=nil{return e}
  var extra any;if d.Decode(&extra)!=io.EOF{return errors.New("trailing input")}
  page,e:=query(b,idx,req);if e!=nil{return e}
  return json.NewEncoder(os.Stdout).Encode(page)
 }
 return errors.New("invalid command")
}
func main(){if e:=run(os.Args[1:]);e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}}
