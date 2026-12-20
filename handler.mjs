import { createPublicKey,verify } from "node:crypto";
import { policy,validAction,services } from "./shared.mjs";
import { mailbox,initialize } from "./data.mjs";

async function body(req,max) {
  let n=0;
  const chunks=[];
  for await (const chunk of req) {
    n+=chunk.length;
    if(n>max) throw new RangeError("Too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
export async function app(db,origin,pin) {
  if(!/^https:\/\/[a-z0-9][a-z0-9-]*\.onrender\.com$/.test(origin)) throw new Error("Invalid external URL");
  const key=createPublicKey(pin);
  if(key.asymmetricKeyType!=="ed25519") throw new Error("Invalid operator key");
  const state=await initialize(db);
  const host=new URL(origin).host;
  let pending=false;
  const timer=setInterval(async()=>{
    if(pending) return;
    pending=true;
    try {await state.refresh();}
    catch {console.warn("Permission refresh unavailable");}
    finally {pending=false;}
  },4000);
  timer.unref();

  async function handle(req,res) {
    function reply(status,value={ok:false}) {
      res.writeHead(status,{...policy,"Content-Type":"application/json"});
      res.end(JSON.stringify(value));
    }
    const deny=()=>{
      res.setHeader("WWW-Authenticate",'Bearer realm="The Hum"');
      return reply(401,{ok:false,reason:"denied"});
    };
    if(req.method==="GET" && req.url==="/healthz") return state.ready()?reply(200,{ok:true}):reply(503);
    if(req.headersDistinct.host?.length!==1 || req.headers.host!==host) return reply(421);
    if(req.url==="/operator") {
      const signature=req.headers["x-hum-signature"];
      if(req.method!=="POST" || !/^[\w-]{86}$/.test(signature??"") || req.headersDistinct["x-hum-signature"]?.length!==1) return deny();
      const raw=await body(req,4*1024*1024);
      if(!verify(null,raw,key,Buffer.from(signature,"base64url"))) return deny();
      const command=JSON.parse(raw.toString());
      if(command.origin!==origin || !Number.isSafeInteger(command.at) || Math.abs(Date.now()-command.at)>120000 ||
          !/^[0-9a-f-]{36}$/.test(command.nonce)) return deny();
      const result=await state.manage(command);
      return result?reply(200,result):reply(409);
    }
    const route=/^\/v1\/([a-z]+\.hum)(\/.*)$/.exec(req.url);
    if(!route || !services.includes(route[1]) || req.headersDistinct.authorization?.length!==1) return deny();
    const [,domain,path]=route;
    const auth=req.headers.authorization;
    const me=state.authorized(domain,auth);
    if(!me) return deny();
    if(domain==="mail.hum") {
      if(path!=="/messages") return reply(404);
      if(req.method!=="POST") return reply(405);
      if(req.headers["content-type"]!=="application/json") return reply(415);
      const action=JSON.parse((await body(req,16384)).toString());
      if(!validAction(action)) return reply(400);
      if(state.authorized(domain,auth)!==me) return deny();
      const data=await mailbox(db,me,action);
      return reply(data.ok?200:data.reason==="limited"?429:data.reason==="unavailable"?404:400,data);
    }
    if(req.method!=="GET" && req.method!=="HEAD") return reply(405);
    const asset=state.lookup(domain,path);
    if(!asset) return reply(404);
    res.writeHead(200,{...policy,"Content-Type":asset.type,"Content-Length":asset.body.length});
    res.end(req.method==="GET"?asset.body:undefined);
  }
  return {close:()=>clearInterval(timer),handle:(req,res)=>handle(req,res).catch(error=>{
    if(res.destroyed||res.writableEnded) return;
    const status=error instanceof SyntaxError?400:error instanceof RangeError?413:503;
    res.writeHead(status,policy);
    res.end();
  })};
}
