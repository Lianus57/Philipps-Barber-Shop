import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import pg from "pg";
import { randomUUID, randomBytes, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
const scrypt=promisify(scryptCallback);
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SignJWT, jwtVerify } from "jose";
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse
} from "@simplewebauthn/server";

const __dirname=path.dirname(fileURLToPath(import.meta.url));
const app=express();
app.set("trust proxy",1);
app.use(helmet({contentSecurityPolicy:false,crossOriginEmbedderPolicy:false}));
app.use(express.json({limit:"100kb"}));
const {Pool}=pg;
if(!process.env.DATABASE_URL) throw new Error("DATABASE_URL fehlt. Bitte die Supabase-Postgres-Verbindung in Render eintragen.");
if(!process.env.SESSION_SECRET) throw new Error("SESSION_SECRET fehlt.");
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:{rejectUnauthorized:false},max:5});
const secret=new TextEncoder().encode(process.env.SESSION_SECRET);
const rpID=process.env.RP_ID||"philipps-barber-shop-passkeys.onrender.com";
const origin=process.env.APP_ORIGIN||`https://${rpID}`;
const ADMIN_SETUP_SECRET=process.env.ADMIN_SETUP_SECRET||"";
const OPERATOR_KEY=process.env.OPERATOR_KEY||"";
if(!OPERATOR_KEY) console.warn("OPERATOR_KEY fehlt: Passwort-Wiederherstellung ist deaktiviert.");
async function hashPassword(password){const salt=randomBytes(16);const derived=await scrypt(password,salt,64);return salt.toString("hex")+":"+Buffer.from(derived).toString("hex")}
async function verifyPassword(password,stored){if(typeof stored!=="string"||!stored.includes(":"))return false;const [saltHex,hashHex]=stored.split(":");try{const expected=Buffer.from(hashHex,"hex"),actual=Buffer.from(await scrypt(password,Buffer.from(saltHex,"hex"),expected.length));return expected.length===actual.length&&timingSafeEqual(expected,actual)}catch{return false}}
const COOKIE="barber_session",PENDING="barber_pending";
const cookieOptions="Path=/; HttpOnly; Secure; SameSite=Lax";
const parseCookies=req=>Object.fromEntries((req.headers.cookie||"").split(";").map(v=>v.trim()).filter(Boolean).map(v=>{const i=v.indexOf("=");return [v.slice(0,i),decodeURIComponent(v.slice(i+1))]}));
const setCookie=(res,name,value,maxAge)=>res.append("Set-Cookie",`${name}=${encodeURIComponent(value)}; ${cookieOptions}; Max-Age=${maxAge}`);
const clearCookie=(res,name)=>res.append("Set-Cookie",`${name}=; ${cookieOptions}; Max-Age=0`);
async function sign(payload,expires="7d"){return new SignJWT(payload).setProtectedHeader({alg:"HS256"}).setIssuedAt().setExpirationTime(expires).sign(secret)}
async function readToken(token){try{return (await jwtVerify(token,secret)).payload}catch{return null}}
async function session(req){const token=parseCookies(req)[COOKIE];if(!token)return null;const p=await readToken(token);if(!p?.sub)return null;const q=await pool.query("SELECT id,username,is_admin,game_save FROM barber_users WHERE id=$1",[p.sub]);return q.rows[0]||null}
async function requireSession(req,res,next){try{req.user=await session(req);if(!req.user)return res.status(401).json({error:"Bitte zuerst anmelden."});next()}catch(e){next(e)}}
async function initDb(){
 await pool.query(`
 CREATE TABLE IF NOT EXISTS barber_users(
  id UUID PRIMARY KEY, username TEXT NOT NULL, username_key TEXT NOT NULL UNIQUE,
  is_admin BOOLEAN NOT NULL DEFAULT FALSE, game_save JSONB, password_hash TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE TABLE IF NOT EXISTS barber_passkeys(
  credential_id TEXT PRIMARY KEY, user_id UUID NOT NULL REFERENCES barber_users(id) ON DELETE CASCADE,
  public_key BYTEA NOT NULL, counter BIGINT NOT NULL DEFAULT 0, transports JSONB NOT NULL DEFAULT '[]'::jsonb,
  device_type TEXT, backed_up BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE TABLE IF NOT EXISTS barber_challenges(
  id UUID PRIMARY KEY, challenge TEXT NOT NULL, flow_type TEXT NOT NULL, username TEXT,
  user_id UUID, is_admin BOOLEAN NOT NULL DEFAULT FALSE, expires_at TIMESTAMPTZ NOT NULL
 );
 CREATE INDEX IF NOT EXISTS barber_challenges_expiry ON barber_challenges(expires_at);
 `);
 await pool.query("ALTER TABLE barber_users ADD COLUMN IF NOT EXISTS password_hash TEXT");
}
function validName(name){return typeof name==="string"&&/^[a-zA-Z0-9_]{3,20}$/.test(name)}
async function storeChallenge({challenge,type,username=null,userId=null,isAdmin=false}){
 const id=randomUUID();await pool.query("INSERT INTO barber_challenges(id,challenge,flow_type,username,user_id,is_admin,expires_at) VALUES($1,$2,$3,$4,$5,$6,NOW()+INTERVAL '5 minutes')",[id,challenge,type,username,userId,isAdmin]);return id
}
async function pending(req,type){const token=parseCookies(req)[PENDING],p=token&&await readToken(token);if(!p||p.type!==type)return null;const q=await pool.query("SELECT * FROM barber_challenges WHERE id=$1 AND flow_type=$2 AND expires_at>NOW()",[p.id,type]);return q.rows[0]||null}
async function loginResponse(res,user){const token=await sign({sub:user.id});setCookie(res,COOKIE,token,604800);clearCookie(res,PENDING);return {username:user.username,isAdmin:user.is_admin,save:user.game_save||null}}
const authLimit=rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:true,legacyHeaders:false});
app.use("/api/auth",authLimit);
app.get("/api/health",(_req,res)=>res.json({ok:true,service:"philipps-barber-shop-passkeys"}));
app.post("/api/operator/reset-admin-password",async(req,res,next)=>{
 try{
  if(!OPERATOR_KEY)return res.status(503).json({error:"OPERATOR_KEY ist in Render noch nicht eingerichtet."});
  const supplied=String(req.get("x-operator-key")||"");
  const a=Buffer.from(supplied),b=Buffer.from(OPERATOR_KEY);
  if(a.length!==b.length||!timingSafeEqual(a,b))return res.status(403).json({error:"Operator-Key ist falsch."});
  const password=req.body?.newPassword;
  if(typeof password!=="string"||password.length<8||password.length>128)return res.status(400).json({error:"Das neue Passwort muss 8 bis 128 Zeichen lang sein."});
  const hash=await hashPassword(password);
  const result=await pool.query("UPDATE barber_users SET password_hash=$1 WHERE username_key='kng_lianus' RETURNING id,username,is_admin",[hash]);
  if(!result.rowCount)return res.status(404).json({error:"Das Admin-Konto KNG_Lianus existiert in der Server-Datenbank nicht. Der Spielstand wurde nicht verändert."});
  await pool.query("DELETE FROM barber_passkeys WHERE user_id=$1",[result.rows[0].id]);
  res.json({ok:true,message:"Admin-Passwort gesetzt. Alte Passkeys wurden deaktiviert; der Spielstand blieb erhalten."});
 }catch(e){next(e)}
});
app.post("/api/auth/password/login",async(req,res,next)=>{
 try{
  const username=String(req.body?.username||"").trim(),password=req.body?.password;
  if(!validName(username)||typeof password!=="string")return res.status(400).json({error:"Nutzername und Passwort eingeben."});
  const q=await pool.query("SELECT id,username,is_admin,game_save,password_hash FROM barber_users WHERE username_key=$1",[username.toLowerCase()]);
  if(!q.rowCount||!await verifyPassword(password,q.rows[0].password_hash))return res.status(401).json({error:"Nutzername oder Passwort stimmt nicht."});
  const user=q.rows[0];res.json(await loginResponse(res,user));
 }catch(e){next(e)}
});


app.post("/api/auth/register/options",async(req,res,next)=>{
 try{
  const {username,setupCode}=req.body||{};if(!validName(username))return res.status(400).json({error:"Nutzername: 3–20 Zeichen, nur Buchstaben, Zahlen und _."});
  const key=username.toLowerCase(),isAdmin=key==="kng_lianus";
  if(isAdmin&&(!ADMIN_SETUP_SECRET||setupCode!==ADMIN_SETUP_SECRET))return res.status(403).json({error:"Für das Admin-Konto wird der Einrichtungscode aus den Render-Umgebungsvariablen benötigt."});
  if(!isAdmin&&key==="kng_lianus")return res.status(403).json({error:"Dieser Name ist reserviert."});
  const exists=await pool.query("SELECT 1 FROM barber_users WHERE username_key=$1",[key]);if(exists.rowCount)return res.status(409).json({error:"Dieser Nutzername ist bereits vergeben."});
  const userId=randomUUID();
  const options=await generateRegistrationOptions({rpName:"Philipps Barber Shop",rpID,userID:Buffer.from(userId.replaceAll("-",""),"hex"),userName:username,userDisplayName:username,attestationType:"none",authenticatorSelection:{residentKey:"preferred",userVerification:"required"}});
  const id=await storeChallenge({challenge:options.challenge,type:"register",username,userId,isAdmin});
  setCookie(res,PENDING,await sign({id,type:"register"},"5m"),300);
  res.json(options);
 }catch(e){next(e)}
});
app.post("/api/auth/register/verify",async(req,res,next)=>{
 try{
  const c=await pending(req,"register");if(!c)return res.status(400).json({error:"Die Passkey-Anfrage ist abgelaufen. Bitte erneut versuchen."});
  const verification=await verifyRegistrationResponse({response:req.body,expectedChallenge:c.challenge,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true});
  if(!verification.verified||!verification.registrationInfo)return res.status(400).json({error:"Der Passkey konnte nicht bestätigt werden."});
  const info=verification.registrationInfo,cred=info.credential;
  const client=await pool.connect();
  try{
   await client.query("BEGIN");
   const u=await client.query("INSERT INTO barber_users(id,username,username_key,is_admin,game_save) VALUES($1,$2,$3,$4,NULL) RETURNING id,username,is_admin,game_save",[c.user_id,c.username,c.username.toLowerCase(),c.is_admin]);
   await client.query("INSERT INTO barber_passkeys(credential_id,user_id,public_key,counter,transports,device_type,backed_up) VALUES($1,$2,$3,$4,$5,$6,$7)",[cred.id,c.user_id,Buffer.from(cred.publicKey),cred.counter,JSON.stringify(cred.transports||[]),info.credentialDeviceType,info.credentialBackedUp]);
   await client.query("DELETE FROM barber_challenges WHERE id=$1",[c.id]);await client.query("COMMIT");
   const user=u.rows[0];res.json(await loginResponse(res,user));
  }catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}
 }catch(e){next(e)}
});
app.post("/api/auth/login/options",async(req,res,next)=>{
 try{
  const {username}=req.body||{};if(!validName(username))return res.status(400).json({error:"Bitte deinen Nutzernamen eingeben."});
  const q=await pool.query("SELECT id,username FROM barber_users WHERE username_key=$1",[username.toLowerCase()]);if(!q.rowCount)return res.status(404).json({error:"Konto nicht gefunden. Prüfe den Nutzernamen oder erstelle ein Konto."});
  const u=q.rows[0],pass=await pool.query("SELECT credential_id,transports FROM barber_passkeys WHERE user_id=$1",[u.id]);
  if(!pass.rowCount)return res.status(400).json({error:"Für dieses Konto ist noch kein Passkey gespeichert."});
  const options=await generateAuthenticationOptions({rpID,allowCredentials:pass.rows.map(p=>({id:p.credential_id,transports:p.transports||[]})),userVerification:"required"});
  const id=await storeChallenge({challenge:options.challenge,type:"login",username:u.username,userId:u.id});
  setCookie(res,PENDING,await sign({id,type:"login"},"5m"),300);res.json(options);
 }catch(e){next(e)}
});
app.post("/api/auth/login/verify",async(req,res,next)=>{
 try{
  const c=await pending(req,"login");if(!c)return res.status(400).json({error:"Die Anmeldung ist abgelaufen. Bitte erneut versuchen."});
  const credId=req.body?.id;if(typeof credId!=="string")return res.status(400).json({error:"Ungültige Passkey-Antwort."});
  const q=await pool.query("SELECT p.*,u.id AS uid,u.username,u.is_admin,u.game_save FROM barber_passkeys p JOIN barber_users u ON u.id=p.user_id WHERE p.credential_id=$1 AND p.user_id=$2",[credId,c.user_id]);
  if(!q.rowCount)return res.status(401).json({error:"Dieser Passkey gehört nicht zu diesem Konto."});
  const p=q.rows[0],verification=await verifyAuthenticationResponse({response:req.body,expectedChallenge:c.challenge,expectedOrigin:origin,expectedRPID:rpID,credential:{id:p.credential_id,publicKey:new Uint8Array(p.public_key),counter:Number(p.counter),transports:p.transports||[]},requireUserVerification:true});
  if(!verification.verified)return res.status(401).json({error:"Passkey-Anmeldung fehlgeschlagen."});
  await pool.query("UPDATE barber_passkeys SET counter=$1 WHERE credential_id=$2",[verification.authenticationInfo.newCounter,p.credential_id]);
  await pool.query("DELETE FROM barber_challenges WHERE id=$1",[c.id]);
  res.json(await loginResponse(res,{id:p.uid,username:p.username,is_admin:p.is_admin,game_save:p.game_save}));
 }catch(e){next(e)}
});
app.get("/api/auth/session",async(req,res,next)=>{try{const u=await session(req);if(!u)return res.status(401).json({error:"Nicht angemeldet."});res.json({username:u.username,isAdmin:u.is_admin,save:u.game_save||null})}catch(e){next(e)}});
app.post("/api/auth/logout",(_req,res)=>{clearCookie(res,COOKIE);clearCookie(res,PENDING);res.json({ok:true})});
app.post("/api/game/save",requireSession,async(req,res,next)=>{try{const save=req.body?.save;if(!save||typeof save!=="object"||Array.isArray(save))return res.status(400).json({error:"Ungültiger Spielstand."});await pool.query("UPDATE barber_users SET game_save=$1 WHERE id=$2",[JSON.stringify(save),req.user.id]);res.json({ok:true})}catch(e){next(e)}});
app.post("/api/game/import",requireSession,async(req,res,next)=>{try{const {format,username,save}=req.body||{};if(format!=="philipps-barber-legacy-v1"||String(username||"").toLowerCase()!==req.user.username.toLowerCase()||!save||typeof save!=="object"||Array.isArray(save))return res.status(400).json({error:"Die Exportdatei passt nicht zu diesem Konto."});await pool.query("UPDATE barber_users SET game_save=$1 WHERE id=$2",[JSON.stringify(save),req.user.id]);res.json({ok:true,save})}catch(e){next(e)}});
app.get("/operator-reset",(_req,res)=>res.type("html").send(`<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Admin-Passwort zurücksetzen</title><style>body{font:16px system-ui;background:#101311;color:#f4ead7;max-width:440px;margin:12vh auto;padding:24px}input,button{box-sizing:border-box;width:100%;padding:13px;margin:7px 0;border-radius:9px;border:1px solid #68736a;background:#202920;color:#f4ead7}button{background:#e4b85c;color:#211b10;font-weight:800;cursor:pointer}p{color:#a9b2a9}</style><h1>Admin-Passwort zurücksetzen</h1><p>Setzt das Passwort für KNG_Lianus. Der vorhandene Spielstand bleibt erhalten.</p><form id="f"><input id="key" type="password" placeholder="OPERATOR_KEY" required autocomplete="off"><input id="pw" type="password" placeholder="Neues Passwort (mind. 8 Zeichen)" required minlength="8"><input id="confirm" type="password" placeholder="Passwort wiederholen" required minlength="8"><button>Passwort zurücksetzen</button></form><p id="status" role="status"></p><script>document.getElementById("f").addEventListener("submit",async e=>{e.preventDefault();const p=document.getElementById("pw").value;if(p!==document.getElementById("confirm").value){document.getElementById("status").textContent="Die Passwörter stimmen nicht überein.";return}const r=await fetch("/api/operator/reset-admin-password",{method:"POST",headers:{"Content-Type":"application/json","x-operator-key":document.getElementById("key").value},body:JSON.stringify({newPassword:p})});const d=await r.json().catch(()=>({error:"Serverantwort ungültig."}));document.getElementById("status").textContent=r.ok?d.message:d.error;if(r.ok){document.getElementById("key").value="";document.getElementById("pw").value="";document.getElementById("confirm").value=""}})</script></html>`));
app.get("/",async(_req,res,next)=>{try{const page=await readFile(path.join(__dirname,"index.html"),"utf8");res.type("html").send(page.replace("window.PASSKEY_MODE = false;","window.PASSKEY_MODE = true;"))}catch(e){next(e)}});
app.use("/images",express.static(path.join(__dirname,"images"),{index:false,fallthrough:false}));
app.get("/auth-client.js",(_req,res)=>res.sendFile(path.join(__dirname,"auth-client.js")));
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:"Serverfehler. Bitte später erneut versuchen."})});
await initDb();
const port=process.env.PORT||10000;
app.listen(port,"0.0.0.0",()=>console.log("Philipps Barber Shop läuft mit Passwort-Anmeldung auf "+port));
