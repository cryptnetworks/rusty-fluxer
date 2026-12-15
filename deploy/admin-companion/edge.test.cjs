// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const http=require('node:http');
const fs=require('node:fs/promises');
const os=require('node:os');
const path=require('node:path');
const {makeRelay}=require('./edge.cjs');
test('Scoped admin reads use the private operator; neighboring routes stay ordinary',async()=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),'admin-edge-test-'));
 const endpoints=[];
 const serve=port=>new Promise(resolve=>{
  const s=http.createServer((req,res)=>res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({port,path:req.url})));
  s.listen(port,'127.0.0.1',()=>resolve(s));
 });
 let relay;
 try{
  await fs.writeFile(path.join(root,'index.html'),'<html><head></head><body></body></html>');
  endpoints.push(await serve(8089),await serve(18088));
  relay=await makeRelay({root,origin:new URL('http://127.0.0.1:18390'),rustPort:18088});
  await new Promise(resolve=>relay.listen(18390,'127.0.0.1',resolve));
  for(const [route,port] of [['/api/v1/admin/audit-logs?access=read',8089],['/api/v1/admin/audit-logs/123',8089],['/api/v1/admin/audit-logs/123/notes',18088],['/api/v1/admin/report-reasons',8089],['/api/v1/admin/report-reasons/123',18088],['/api/v1/admin/report-groups?status=pending',8089],['/api/v1/admin/report-groups/123',18088],['/api/v1/admin/reports?status=pending',8089],['/api/v1/admin/reports/123',8089],['/api/v1/admin/reports/123/notes',18088],['/api/v1/admin/guilds?q=123',8089],['/api/v1/admin/guilds/123',8089],['/api/v1/guilds/123',18088],['/api/v1/admin/guilds/123/members',18088],['/api/v1/admin/users/123',8089],['/api/v1/admin/users/123/guilds?limit=200&with_counts=true',8089],['/api/v1/admin/users/123/guilds/456',18088],['/api/v1/users/123',18088],['/api/v1/admin/users/123/sessions',18088]]){
   const res=await fetch('http://127.0.0.1:18390'+route);
   assert.equal(res.status,200);
   assert.deepEqual(await res.json(),{port,path:route.slice(4)});
  }
  assert.equal((await (await fetch('http://127.0.0.1:18390/api/v1/admin/report-groups',{method:'POST'})).json()).port,18088);
  assert.equal((await (await fetch('http://127.0.0.1:18390/api/v1/admin/report-reasons',{method:'POST'})).json()).port,18088);
  assert.equal((await (await fetch('http://127.0.0.1:18390/api/v1/admin/audit-logs',{method:'POST'})).json()).port,18088);
  assert.equal((await (await fetch('http://127.0.0.1:18390/api/v1/admin/reports/123',{method:'PATCH'})).json()).port,8089);
  const reportsWrite = await fetch('http://127.0.0.1:18390/api/v1/admin/reports',{method:'POST'});
  assert.equal((await reportsWrite.json()).port,18088);
  const unsupported = await fetch('http://127.0.0.1:18390/api/v1/admin/users/123',{method:'POST'});
  assert.equal((await unsupported.json()).port,18088);
  assert.equal((await fetch('http://127.0.0.1:18390/api/v1/admin/users/123',{headers:{Origin:'http://other.invalid'}})).status,403);
  assert.equal((await fetch('http://127.0.0.1:18390/api/v1/admin/guilds/123',{headers:{Origin:'http://other.invalid'}})).status,403);
 }finally{
  for(const s of [relay,...endpoints])if(s)await new Promise(resolve=>s.close(resolve));
  await fs.rm(root,{recursive:true,force:true});
 }
});
