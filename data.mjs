import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { services, alias, lifetime, builtins, readPublication } from "./shared.mjs";

const digest = value => createHash("sha256").update(value).digest("hex");
const toTicket = (payload,key) => JSON.stringify({
  payload,signature:sign(null,Buffer.from(payload),key).toString("base64url"),
});

export function compileSites(sites) {
  const assets=new Map();
  for (const name of builtins) {
    const files=sites[name];
    const routes=readPublication(Object.keys(files),file=>Buffer.from(files[file],"base64"));
    assets.set(name,routes);
  }
  return assets;
}

export async function initialize(db) {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS authority (
      singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
      signing text NOT NULL, pin text NOT NULL, publication jsonb
    );
    CREATE TABLE IF NOT EXISTS operators_log (nonce uuid PRIMARY KEY, stamp timestamptz DEFAULT now());
    CREATE TABLE IF NOT EXISTS members (
      handle text PRIMARY KEY, expires bigint NOT NULL, hashes jsonb NOT NULL, revoked boolean NOT NULL DEFAULT false
    );
    CREATE TABLE IF NOT EXISTS messages (
      seq serial PRIMARY KEY, sender text NOT NULL REFERENCES members(handle),
      recipient text NOT NULL REFERENCES members(handle), nonce uuid NOT NULL, body text NOT NULL,
      sent double precision NOT NULL, seen boolean NOT NULL DEFAULT false, UNIQUE(sender,nonce)
    );
    CREATE INDEX IF NOT EXISTS incoming ON messages(recipient,sender,seq);
    CREATE INDEX IF NOT EXISTS outgoing ON messages(sender,recipient,seq);
    CREATE INDEX IF NOT EXISTS recent ON messages(sender,sent);
  `);
  const keys=generateKeyPairSync("ed25519");
  await db.query("INSERT INTO authority(signing,pin) VALUES ($1,$2) ON CONFLICT DO NOTHING",[
    keys.privateKey.export({type:"pkcs8",format:"pem"}),keys.publicKey.export({type:"spki",format:"pem"}),
  ]);
  const {rows:[owner]}=await db.query("SELECT signing,pin,publication FROM authority");
  let publications=owner.publication?compileSites(owner.publication):new Map();
  let grants=new Map(), deadline=0;
  let change=0;
  async function refresh() {
    const epoch=++change;
    const now=Date.now();
    const {rows}=await db.query("SELECT handle,expires,hashes FROM members WHERE NOT revoked AND expires>$1",[now]);
    if(epoch!==change) return;
    const next=new Map();
    for(const row of rows) for(const domain of services) {
      next.set(domain+"/"+row.hashes[domain],{handle:row.handle,until:Number(row.expires)});
    }
    grants=next;
    deadline=now+10000;
  }
  await refresh();

  function authorized(domain,authorization) {
    if(Date.now()>=deadline || !/^Bearer [\w-]{43}$/.test(authorization??"")) return;
    const record=grants.get(domain+"/"+digest(authorization.slice(7)));
    if(record && record.until>Date.now()) return record.handle;
  }

  async function manage({nonce,action,handle,sites,origin}) {
    const ok=await db.query("INSERT INTO operators_log(nonce) VALUES ($1) ON CONFLICT DO NOTHING RETURNING nonce",[nonce]);
    if(!ok.rows.length) return;
    if(action==="publish") {
      const next=compileSites(sites);
      await db.query("UPDATE authority SET publication=$1::jsonb",[JSON.stringify(sites)]);
      publications=next;
      return {published:[...next.keys()]};
    }
    if(action==="status") {
      const {rows}=await db.query("SELECT handle,expires,revoked FROM members ORDER BY handle");
      return {members:rows,pin:owner.pin,published:[...publications.keys()]};
    }
    if(typeof handle!=="string" || !alias.test(handle) || /^(con|prn|aux|nul|com\d|lpt\d)$/.test(handle)) return;
    if(action==="revoke") {
      const result=await db.query("UPDATE members SET revoked=true WHERE handle=$1 AND NOT revoked RETURNING handle",[handle]);
      if(!result.rows.length) return;
      await refresh();
      return {revoked:handle};
    }
    if(action!=="issue" && action!=="reissue") return;
    const issuedAt=Date.now(),validUntil=issuedAt+lifetime;
    const permits=services.map(domain=>({
      domain,endpoint:origin+"/v1/"+domain,certificate:"",pass:randomBytes(32).toString("base64url"),
    }));
    const hashes=Object.fromEntries(permits.map(p=>[p.domain,digest(p.pass)]));
    const record=await db.query(action==="issue"?
      "INSERT INTO members(handle,expires,hashes) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING handle":
      "UPDATE members SET expires=$2,hashes=$3 WHERE handle=$1 AND NOT revoked RETURNING handle",
      [handle,validUntil,JSON.stringify(hashes)]);
    if(!record.rows.length) return;
    await refresh();
    return {file:toTicket(JSON.stringify({kind:"hum-cloud-v1",handle,issuedAt,validUntil,permits}),owner.signing)};
  }
  return {
    refresh,authorized,manage,
    ready:()=>Date.now()<deadline,
    lookup:(domain,path)=>publications.get(domain)?.get(path),
  };
}

export async function mailbox(db,me,a) {
  if (a.type==="inbox") {
    const {rows}=await db.query(`WITH own AS (
      SELECT *,CASE WHEN sender=$1 THEN recipient ELSE sender END AS peer
      FROM messages WHERE sender=$1 OR recipient=$1
    ), grouped AS (
      SELECT peer,max(seq) AS latest,count(*) FILTER (WHERE recipient=$1 AND NOT seen)::int AS unread
      FROM own GROUP BY peer
    ) SELECT peer,latest,unread,substr(body,1,100) AS preview,sent FROM grouped
      JOIN messages ON latest=seq ORDER BY latest DESC LIMIT 256`,[me]);
    return {ok:true,threads:rows};
  }
  const {peer}=a;
  if(peer===me) return {ok:false,reason:"invalid"};
  if(a.type==="thread") {
    const {rows}=await db.query(`SELECT seq,sender,recipient,body,sent FROM messages
      WHERE ((sender=$1 AND recipient=$2) OR (recipient=$1 AND sender=$2)) AND seq<$3
      ORDER BY seq DESC LIMIT 51`,[me,peer,Math.min(2147483647,a.before??2147483647)]);
    return {ok:true,messages:rows.slice(0,50).reverse(),older:rows.length>50};
  }
  if(a.type==="read") {
    await db.query("UPDATE messages SET seen=true WHERE sender=$1 AND recipient=$2 AND seq<=$3 AND NOT seen",
      [peer,me,Math.min(a.through,2147483647)]);
    return {ok:true};
  }
  // Serialize sends per sender across overlapping requests and deploys.
  return db.transaction(async tx=>{
    await tx.query("SELECT handle FROM members WHERE handle=$1 FOR UPDATE",[me]);
    const prior=await tx.query("SELECT recipient,body FROM messages WHERE sender=$1 AND nonce=$2",[me,a.id]);
    if(prior.rows.length) {
      const message=prior.rows[0];
      return message.recipient===peer && message.body===a.body?{ok:true}:{ok:false,reason:"invalid"};
    }
    const now=Date.now();
    const rate=await tx.query("SELECT count(*)::int AS n FROM messages WHERE sender=$1 AND sent>$2",[me,now-60000]);
    if(rate.rows[0].n>=30) return {ok:false,reason:"limited"};
    const active=await tx.query("SELECT handle FROM members WHERE handle IN ($1,$2) AND NOT revoked AND expires>$3",[me,peer,now]);
    if(active.rows.length!==2) return {ok:false,reason:"unavailable"};
    await tx.query("INSERT INTO messages(sender,recipient,nonce,body,sent) VALUES($1,$2,$3,$4,$5)",[me,peer,a.id,a.body,now]);
    return {ok:true};
  });
}
