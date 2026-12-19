// Optional local tests. No real vault, password, macOS service or installed Obsidian is used.
"use strict";
const assert=require("node:assert/strict"), fs=require("node:fs"), os=require("node:os");
const crypto=require("node:crypto"), vm=require("node:vm"), path=require("node:path"), net=require("node:net");
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"vl-tests-"));
const root=path.join(tmp,"LockedNotes"), check=path.join(tmp,"check"), sock=path.join(tmp,"session.sock");
fs.mkdirSync(root);
const salt=crypto.randomBytes(32);
const key=crypto.pbkdf2Sync("mock-не-пароль",salt,600000,32,"sha256");
fs.writeFileSync(check,Buffer.concat([salt,crypto.createHmac("sha256",key).update("VaultLatch/check/v1").digest()]));
let connections=0;
const {publicKey,privateKey}=crypto.generateKeyPairSync("ed25519");
fs.writeFileSync(path.join(tmp,".vaultlatch-public-v7"),publicKey.export({format:"der",type:"spki"}).subarray(-32));
const hash=b=>crypto.createHash("sha256").update(b).digest();
const jk=crypto.createHmac("sha256",key).update("VaultLatch/journal-key/v2").digest();
const journalTag=(name,p,sha)=>crypto.createHmac("sha256",jk).update(["VaultLatch/open/v2",name,p,sha].join("\0")).digest("base64");
let delayNext,refuse=false, corrupt=false, replay=false, previousFrame, auths=0;
const issued=new Map();
const server=net.createServer(c=>{
 connections++;
 let request="";
 c.on("error",()=>{});
 c.on("data",b=>{
  request+=b.toString("utf8");
  if(!request.endsWith("\n")) return;
  request=request.slice(0,-1);
  const r=JSON.parse(request);
  assert.deepEqual(Object.keys(r).sort(),["digest","name","nonce","op","path"]);
  assert.match(r.nonce,/^[a-f0-9]{64}$/);
  assert(!request.includes(key.toString("base64")));
  function reply(value,status=1) {
   const packet=Buffer.concat([Buffer.from([status]),Buffer.from(value)]);
   const sig=crypto.sign(null,Buffer.concat([hash(request),hash(packet)]),privateKey);
   if(corrupt)sig[0]^=1;
   const frame=replay?previousFrame:Buffer.concat([sig,packet]);
   previousFrame=frame;
   c.write(frame.subarray(0,20));
   setImmediate(()=>c.end(frame.subarray(20)));
  }
  if(!fs.readFileSync(check).subarray(0,32).equals(salt))return reply("Приложение и хранилище используют разные ключи.",0);
  if(r.op==="ping")return reply("VL7");
  if(r.op==="tag"||r.op==="release"){
   if(issued.get(r.name)!==r.digest)return reply("нет разрешения",0);
   if(r.op==="release"){issued.delete(r.name);return reply("");}
   return reply(journalTag(r.name,r.path,r.digest));
  }
  const input=r.op==="new"?"":fs.readFileSync(path.join(root,r.path),"utf8");
  assert.equal(hash(input).toString("base64"),r.digest);
  if(r.op==="open"||r.op==="restore"){
   auths++;
   if(refuse)return reply("Отменено",0);
   if(r.op==="open")issued.set(r.name,r.digest);
   const answer=()=>reply(decrypt(input,{key,salt}));
   if(delayNext){const go=delayNext;delayNext=null;go(answer);return;}
   return answer();
  }
  assert(["new","seal"].includes(r.op));
  reply(seal(input,{key,salt}));
 });
});

class TFile { constructor(p) {this.path=p;this.basename=path.basename(p,".md");this.extension="md";} }
class TFolder { constructor(p) {this.path=p;} }
const fakeElement=(tag="div",opts={})=>({
 tag, textContent:opts.text||"", style:{}, children:[],
 createEl(t,o){const el=fakeElement(t,o);this.children.push(el);return el;},
 createDiv(o){return this.createEl("div",o);},createSpan(o){return this.createEl("span",o);},
 addClass(){},setAttribute(){},focus(){},empty(){this.children.length=0;},
 find(text){ if(this.textContent===text) return this; for(const node of this.children){const found=node.find(text);if(found)return found;} }
});
let currentModal=null;
class Modal {
  constructor(instance){
    assert.equal(instance,app,"Modal requires the Obsidian App, not Plugin");
    this.app=instance;this.titleEl={};this.contentEl=fakeElement();this.modalEl=fakeElement();
  }
  open(){currentModal=this;this.onOpen?.();}
  close(){currentModal=null;this.onClose?.();}
}
class Plugin {
  constructor(app){this.app=app;}
  addStatusBarItem(){return fakeElement();}
  async loadData(){return this.cfg;}
  async saveData(c){this.cfg=c;}
  registerEvent(){} addCommand(c){(this.commands??={})[c.id]=c;} registerDomEvent(_,__,cb){this.click=cb;}
  registerMarkdownCodeBlockProcessor(_,cb){this.render=cb;}
}
const notices=[];
const mocks={Plugin,Modal,TFile,TFolder,Notice:class{constructor(m){notices.push(m);}}};
const io=process.argv.includes("--socket") ? net : {createConnection(){
  const E=require("node:events");
  const caller=new E(),peer=new E();
  caller.write=b=>peer.emit("data",b);
  peer.write=b=>caller.emit("data",Buffer.from(b));
  peer.end=b=>{peer.write(b); caller.emit("end");};
  caller.destroy=caller.setTimeout=()=>{};
  server.emit("connection",peer);
  setImmediate(()=>caller.emit("connect"));
  return caller;
}};
const box={module:{},require:n=>n==="obsidian"?mocks:n==="net"?io:require(n),setTimeout,clearTimeout,document:{}};
const source=fs.readFileSync(path.join(__dirname,"../Plugin/vaultlatch/main.js"),"utf8")
.replace('"/Volumes/VaultLatch/LockedNotes"',JSON.stringify(root))
.replace('"/Volumes/VaultLatch/.vaultlatch-keys-v1"',JSON.stringify(check))
.replace(/path: "\/tmp\/vaultlatch-"[^}]+/, "path: "+JSON.stringify(sock));
vm.runInNewContext(source+"\nmodule.exports={VaultLatch,parse,rpc};",box);
const {VaultLatch,parse,rpc}=box.module.exports;
const LABEL="VaultLatch/note/v1", FENCE=String.fromCharCode(96).repeat(3)+"vaultlatch", HEADER="VL1.", LIMIT=8388608;
function ensure(condition,reason){if(!condition)throw Error(reason);}
function noteKey(key, id) {
  return crypto.createHmac("sha256", key).update(LABEL).update(id).digest();
}
function seal(plain, session) {
  ensure(Buffer.byteLength(plain) <= LIMIT, "Размер заметки превышает 8 МиБ.");
  const id = crypto.randomBytes(16), iv = crypto.randomBytes(12);
  const header = Buffer.concat([session.salt, id, iv]);
  const key = noteKey(session.key, id);
  try {
    const aes = crypto.createCipheriv("aes-256-gcm", key, iv);
    aes.setAAD(Buffer.concat([Buffer.from(HEADER), header]));
    const out = Buffer.concat([aes.update(plain,"utf8"), aes.final()]);
    const body = Buffer.concat([header, aes.getAuthTag(), out]).toString("base64");
    return FENCE + "\n" + HEADER + body + "\n```\n";
  } finally { key.fill(0); }
}
function decrypt(text, session) {
  const b = parse(text);
  ensure(b, "Это обычная заметка.");
  ensure(session.salt.equals(b.subarray(0,32)), "Другой ключ хранилища. Проверьте резервную копию параметров.");
  const key = noteKey(session.key,b.subarray(32,48));
  try {
    const aes = crypto.createDecipheriv("aes-256-gcm",key,b.subarray(48,60));
    aes.setAAD(Buffer.concat([Buffer.from(HEADER),b.subarray(0,60)]));
    aes.setAuthTag(b.subarray(60,76));
    const data = Buffer.concat([aes.update(b.subarray(76)),aes.final()]);
    try { return data.toString("utf8"); } finally { data.fill(0); }
  } catch {
    throw new Error("Проверка подлинности не пройдена. Исходный файл не изменён.");
  } finally { key.fill(0); }
}


const files=new Map(), listeners={};
let leaves=[];
const vault={
 adapter:{getBasePath:()=>root},on:(name,cb)=>listeners[name]=cb,
 getAbstractFileByPath:p=>files.get(p),getMarkdownFiles:()=>[...files.values()].filter(f=>f instanceof TFile),
 read:f=>fs.promises.readFile(path.join(root,f.path),"utf8"),
 async create(p,v){const f=new TFile(p);fs.mkdirSync(path.dirname(path.join(root,p)),{recursive:true});fs.writeFileSync(path.join(root,p),v,{flag:"wx"});files.set(p,f);return f;},
 async process(f,fn){const filename=path.join(root,f.path);const value=fn(fs.readFileSync(filename,"utf8"));fs.writeFileSync(filename,value);return value;}
};
const journal=path.join(tmp,".vaultlatch-open-v1");
fs.mkdirSync(journal);
let failOpen=false;
function newLeaf(){
 const leaf={
  view:{file:null,save:async()=>{},getViewData:()=>undefined},
  getViewState(){return this.view.file ? {type:"markdown",state:{file:this.view.file.path}} : {type:"empty"};},
  async setViewState(state){assert.equal(state.type,"empty");this.view.file=null;},
  async openFile(file,state){
   if(failOpen) throw Error("load failure");
   this.view.file=file;this.mode=state?.state?.mode;
   this.text=await vault.read(file);
   if(!leaves.includes(this)) leaves.push(this);
   listeners["file-open"](file);
  }
 };
 return leaf;
}
const app={vault,workspace:{
 getLeavesOfType:()=>leaves,onLayoutReady:cb=>cb(),on:(name,cb)=>listeners[name]=cb,
 getLeaf:()=>newLeaf(),revealLeaf:async leaf=>assert(leaves.includes(leaf)),
 getActiveFile:()=>leaves[0]?.view.file
}};
async function settle(plugin) {
 listeners["layout-change"]();
 await plugin.chain;await plugin.closeJobs;
}
function verifyRecord(file,backup) {
 const names=fs.readdirSync(journal);
 assert.equal(names.length,1);
 const name=names[0];
 const record=JSON.parse(fs.readFileSync(path.join(journal,name),"utf8"));
 assert.equal(record.path,file.path);
 assert.equal(record.backup,backup);
 assert.equal(record.version,2);
 const mac=journalTag(name,file.path,hash(backup).toString("base64"));
 assert.equal(record.mac,mac);
 return name;
}
function menu(file,expected){
 const items=[];
 listeners["file-menu"]({addItem(fn){
   const item={setTitle(t){this.title=t;return this;},setIcon(){return this;},onClick(f){this.click=f;return this;}};
   fn(item);items.push(item);
 }},file,"file-explorer");
 assert.deepEqual(items.map(i=>i.title),[expected]);
 return items[0].click;
}
function clickButton(label) {
 const button=currentModal.contentEl.find(label);
 assert(button && !button.disabled,"missing or disabled button "+label);
 return button.onclick();
}
async function testMenu(plugin,session){
 const doc=await vault.create("Тест меню/без защиты.md","первая версия");
 const parent=new TFolder("Тест меню");
 files.set(parent.path,parent);
 const before=connections;
 menu(doc,"Защитить заметку")();
 assert.equal(currentModal.titleEl.textContent,"Защитить заметку?");
 assert.equal(connections,before);
 clickButton("Отмена");
 assert.equal(currentModal,null);
 assert.equal(await vault.read(doc),"первая версия");
 let restored=0;
 const tab={
  view:{file:doc,getViewData:()=>"правки",save:async()=>vault.process(doc,()=>"правки")},
  getViewState(){return this.view.file ? {type:"markdown",state:{file:this.view.file.path}} : {type:"empty"};},
  async setViewState(state){assert.equal(state.type,"empty");this.view.file=null;},
  async openFile(file){restored++;this.view.file=file;}
 };
 leaves=[tab];
 menu(doc,"Защитить заметку")();
 await clickButton("Защитить");
 assert.equal(currentModal,null);assert.equal(restored,1);
 assert.equal(decrypt(await vault.read(doc),session),"правки");
 leaves=[];
 menu(doc,"Снять защиту заметки")();
 assert.equal(currentModal.titleEl.textContent,"Снять защиту заметки?");
 await clickButton("Снять защиту");
 assert.equal(await vault.read(doc),"правки");
 const backup=fs.readFileSync(check);
 fs.writeFileSync(check,Buffer.alloc(64));
 menu(doc,"Защитить заметку")();
 await clickButton("Защитить");
 assert(currentModal.contentEl.find("Приложение и хранилище используют разные ключи."));
 assert.equal(await vault.read(doc),"правки");
 fs.writeFileSync(check,backup);
 await clickButton("Повторить");
 assert.equal(currentModal,null);
 assert.equal(decrypt(await vault.read(doc),session),"правки");
 const second=await vault.create("Тест меню/вложенная/second.md","a");
 menu(parent,"Защитить папку")();
 assert.equal(currentModal.titleEl.textContent,"Защитить папку?");
 await clickButton("Защитить");
 assert.equal(currentModal,null);assert.equal(decrypt(await vault.read(second),session),"a");
 menu(doc,"Открыть защищённую заметку");
 menu(parent,"Отключить автозащиту папки")();
 await clickButton("Отключить");
 assert.equal(currentModal,null);
 assert.equal(decrypt(await vault.read(doc),session),"правки");
 menu(parent,"Защитить папку");
 menu(doc,"Снять защиту заметки");
 const bad=await vault.create("conflict.md","disk version");
 leaves=[1,2].map(n=>({view:{file:bad,getViewData:()=>String(n)}}));
 menu(bad,"Защитить заметку")();
 await clickButton("Защитить");
 assert(currentModal.contentEl.find("Вкладки содержат разные версии. Проверьте и закройте их вручную."));
 clickButton("Отмена");
 assert.equal(await vault.read(bad),"disk version");
 leaves=[];
 console.log("OK · menu labels, confirmation, cancel, save/reload tab, restore, error, retry, folders, conflicts");
}
async function run(){
 const session={key,salt}, text="Моя заметка\n[[Личная]]\n🗂\r\n";
 for(const input of ["",text,"a".repeat(90000)]){
   const a=seal(input,session),b=seal(input,session);
   assert.notEqual(a,b);assert.equal(decrypt(a,session),input);
   assert.throws(()=>decrypt(a,{key:crypto.randomBytes(32),salt}));
   assert.throws(()=>decrypt(a,{key,salt:crypto.randomBytes(32)}));
   for(const pos of [0,32,48,60,parse(a).length-1]){
     const bytes=parse(a);bytes[pos]^=1;
     const broken=a.replace(parse(a).toString("base64"),bytes.toString("base64"));
     assert.throws(()=>decrypt(broken,session));
   }
 }
 assert.throws(()=>parse(seal("ok",session)+"extra"));
 const plugin=new VaultLatch(app);
 await plugin.onload();
 plugin.commands.check.callback(); await plugin.chain;
 assert(notices[0].includes("пройден"));
 assert.equal(files.size,0);
 corrupt=true;await assert.rejects(()=>rpc("ping"),/Подпись/);corrupt=false;
 await rpc("ping");replay=true;await assert.rejects(()=>rpc("ping"),/Подпись/);replay=false;
 console.log("OK · tampered reply, replay with stale nonce");
 await testMenu(plugin,session);
 const f=await vault.create("Работа/a.md",text), nested=await vault.create("Работа/dir/n.md","n");
 const normal=await vault.create("Работа 2/b.md","ordinary");
 await plugin.setRules(new Set(["Работа"]));
 await plugin.reconcile(true);
 const enc=await vault.read(f);
 assert(!enc.includes("Моя заметка"));assert.equal(decrypt(enc,session),text);
 assert.equal(decrypt(await vault.read(nested),session),"n");
 assert.equal(await vault.read(normal),"ordinary");
 refuse=true;await assert.rejects(()=>plugin.show(f),/Отменено/);refuse=false;
 assert.equal(await vault.read(f),enc);assert.equal(fs.readdirSync(journal).length,0);
 const before=connections;
 plugin.fullScan=true;
 await plugin.reconcile(false);
 plugin.render("unused",fakeElement(),{sourcePath:f.path});
 plugin.click({isTrusted:false,button:0});
 await plugin.chain;
 assert.equal(connections,before,"No key access on startup, render or synthetic click");
 assert.equal(await vault.read(f),enc);
 // A restored tab, a link and synthetic events never unlock anything.
 await newLeaf().openFile(f,{state:{mode:"preview"}});
 await settle(plugin);assert.equal(connections,before);assert.equal(await vault.read(f),enc);
 const row={getAttribute:()=>f.path};
 let stopped=false;
 function click(trusted){
   plugin.click({isTrusted:trusted,button:0,target:{closest:q=>q.startsWith(".nav-")?row:null},
    preventDefault(){},stopImmediatePropagation(){stopped=true;}});
 }
 click(false);await plugin.chain;
 assert(!stopped);assert.equal(connections,before);
 click(true);await plugin.chain;
 assert(stopped);assert.equal(leaves.length,1);
 assert.equal(leaves[0].mode,"source");
 assert.equal(leaves[0].text,text);
 assert.equal(await vault.read(f),text);
 assert(!currentModal);assert.equal(plugin.opened.size,1);assert(!plugin.indicator.hidden);
 verifyRecord(f,enc);
 await plugin.reconcile(true);
 assert.equal(await vault.read(f),text);
 assert.equal(decrypt(await vault.read(nested),session),"n");
 await newLeaf().openFile(f);
 await vault.process(f,()=>"Изменено");
 leaves.shift();await settle(plugin);assert.equal(await vault.read(f),"Изменено");
 const origProcess=vault.process,authBefore=auths;
 vault.process=async()=>{throw Error("disk full");};
 leaves=[];await settle(plugin);
 assert.equal(await vault.read(f),"Изменено");verifyRecord(f,enc);
 assert(plugin.failures.get(f).timer);
 vault.process=origProcess;
 await new Promise(resolve=>setTimeout(resolve,650));await plugin.closeJobs;
 assert.equal(auths,authBefore);
 assert.equal(plugin.failures.size,0);
 console.log("OK · denied unlock, write failure, retained journal, automatic retry without reauthorization");
 const updated=await vault.read(f);
 assert(!updated.includes("Изменено"));assert.equal(decrypt(updated,session),"Изменено");
 assert.equal(fs.readdirSync(journal).length,0);
 await assert.rejects(()=>plugin.replace(f,enc,"bad"));
 assert.equal(await vault.read(f),updated);
 failOpen=true;
 await assert.rejects(()=>plugin.show(f),/load failure/);failOpen=false;
 assert.equal(decrypt(await vault.read(f),session),"Изменено");
 assert.equal(plugin.opened.size,0);
 assert.equal(fs.readdirSync(journal).length,0);
 const oldName=f.path;
 const encrypted=await vault.read(f);
 await plugin.show(f);
 f.path="Работа/ренейм.md";files.delete(oldName);files.set(f.path,f);
 fs.renameSync(path.join(root,oldName),path.join(root,f.path));
 listeners.rename(f,oldName);await plugin.chain;verifyRecord(f,encrypted);
 menu(f,"Заблокировать заметку")();await plugin.chain;
 assert.equal(decrypt(await vault.read(f),session),"Изменено");assert.equal(plugin.opened.size,0);
 assert.equal(leaves[0].mode,"preview");
 leaves=[];
 await plugin.show(f);await plugin.show(nested);
 assert.equal(plugin.opened.size,2);
 plugin.indicator.onclick();await plugin.chain;assert(plugin.indicator.hidden);
 assert.equal(plugin.opened.size,0);
 assert.equal(decrypt(await vault.read(nested),session),"n");
 assert.deepEqual(fs.readdirSync(journal),[]);leaves=[];
 fs.renameSync(journal,journal+"-off");
 const prev=await vault.read(f);
 await assert.rejects(()=>plugin.show(f),/0.7.0/);
 assert.equal(await vault.read(f),prev);
 fs.renameSync(journal+"-off",journal);
 console.log("OK · native tab, restore, trusted click only, two tabs, edit, auto-lock, failed open, rename, lock all, unavailable journal");
 const open=await vault.create("Работа/open.md","open");
 leaves=[{view:{file:open}}];await plugin.reconcile(true);
 assert.equal(await vault.read(open),"open");
 leaves=[];await plugin.reconcile(true);
 assert.equal(decrypt(await vault.read(open),session),"open");
 const link=new TFile("Работа/link.md");files.set(link.path,link);fs.symlinkSync(path.join(root,normal.path),path.join(root,link.path));
 await assert.rejects(()=>plugin.protect(link,session));
 const outside=new TFile("../outside.md");files.set(outside.path,outside);await assert.rejects(()=>plugin.safe(outside));
 assert.equal(await vault.read(normal),"ordinary");
 const added=await vault.create("Работа/another.md","files");
 plugin.schedule(added);clearTimeout(plugin.timer);
 await plugin.reconcile(false);
 assert.equal(decrypt(await vault.read(added),session),"files");
 await plugin.createPrivate(new TFolder("Работа"),"новая");
 const created=files.get("Работа/новая.md");
 assert.equal(await vault.read(created),"");
 await plugin.lock(created,true);assert.equal(decrypt(await vault.read(created),session),"");
 leaves=[];
 const preConflict=await vault.read(f);
 const processFile=vault.process;
 vault.process=async(file,cb)=>{
   await processFile(file,()=>seal("Конкурентное изменение",session));
   return processFile(file,cb);
 };
 await assert.rejects(()=>plugin.show(f),/изменились/);
 vault.process=processFile;
 assert.equal(decrypt(await vault.read(f),session),"Конкурентное изменение");
 assert.deepEqual(fs.readdirSync(journal),[]);assert.equal(plugin.opened.size,0);
 await vault.process(f,()=>preConflict);
 await plugin.show(f);
 plugin.opened.clear();await plugin.resumeRecords();
 assert.equal(plugin.opened.size,0);assert.deepEqual(fs.readdirSync(journal),[]);
 assert.equal(decrypt(await vault.read(f),session),"Изменено");
 leaves=[];
 console.log("OK · concurrent edit during unlock, journal reload");
 await plugin.enqueue(()=>plugin.show(f));
 const waiting=new Promise(resolve=>{delayNext=resolve;});
 const opening=plugin.enqueue(()=>plugin.show(nested));
 const allow=await waiting;
 leaves=[];listeners["layout-change"]();
 await plugin.closeJobs;
 assert(parse(await vault.read(f)),"A stays open behind B authentication");
 allow();await opening;await plugin.closeJobs;
 assert.equal(await vault.read(nested),"n");leaves=[];await settle(plugin);
 assert.equal(issued.size,0);
 console.log("OK · independent auto-lock while another note awaits biometric approval");
 const previous=await vault.read(f);
 await plugin.show(f);
 const recFile=path.join(journal,verifyRecord(f,previous));
 const content=fs.readFileSync(recFile,"utf8");
 fs.writeFileSync(recFile,content.replace("ренейм","путь"));
 await assert.rejects(()=>plugin.lock(f,true),/подпись/);
 assert.equal(await vault.read(f),"Изменено");
 fs.writeFileSync(recFile,content);
 let saved=0;
 leaves[0].view.save=async()=>{saved++;await vault.process(f,()=>"последняя правка");};
 let quitTask;
 listeners.quit({addPromise:task=>quitTask=task});
 await quitTask;assert.equal(saved,1);
 assert.equal(await vault.read(f),"последняя правка");verifyRecord(f,previous);
 console.log("OK · signed journal, quit handoff to native host");
 fs.writeFileSync(check,Buffer.alloc(64));
 await assert.rejects(()=>rpc("ping"));
 plugin.onunload();
 console.log("OK · GCM, Unicode, randomization, tamper, folder scope, lazy unlock, editing, conflicts, links, wrong verifier");
}
const start=()=>run().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>{
 const clean=()=>fs.rmSync(tmp,{recursive:true,force:true});
 if (io===net) server.close(clean); else clean();
});
if(io===net)server.listen(sock,start);else start();
