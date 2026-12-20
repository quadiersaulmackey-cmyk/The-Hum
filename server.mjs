import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import pg from "pg";
import { app } from "./handler.mjs";

async function start() {
  const {DATABASE_URL,RENDER_EXTERNAL_URL,PORT}=process.env;
  if (!DATABASE_URL || !PORT || !RENDER_EXTERNAL_URL) throw new Error("Missing configuration");
  const pool=new pg.Pool({connectionString:DATABASE_URL,max:5,connectionTimeoutMillis:5000,statement_timeout:5000});
  pool.on("error",()=>console.warn("Database connection closed"));
  const db={
    query:(text,args)=>pool.query(text,args),
    exec:text=>pool.query(text),
    async transaction(work) {
      const client=await pool.connect();
      try {
        await client.query("BEGIN");
        const result=await work(client);
        await client.query("COMMIT");
        return result;
      } catch(error) { await client.query("ROLLBACK");throw error; }
      finally { client.release(); }
    },
  };
  const backend=await app(db,RENDER_EXTERNAL_URL,readFileSync("operator.pub","utf8"));
  const server=createServer({requestTimeout:18000,headersTimeout:8000,maxHeaderSize:8192},backend.handle);
  server.setTimeout(20000,socket=>socket.destroy());
  server.maxConnections=128;
  server.listen(Number(PORT),"0.0.0.0",()=>console.log("The Hum staging service ready"));
  process.once("SIGTERM",()=>{
    server.close(async()=>{backend.close();await pool.end();});
  });
}
start().catch(e=>{console.error("Startup failed",String(e.code??e.name).slice(0,35));process.exit(1);});
