import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { timingSafeEqual } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
const { Pool } = pg;

const __dirname=path.dirname(fileURLToPath(import.meta.url));
const app=express();
app.set("trust proxy",1);
app.use(helmet({contentSecurityPolicy:false,crossOriginEmbedderPolicy:false}));
app.use(express.json({limit:"20kb"}));
const OPERATOR_KEY=process.env.OPERATOR_KEY||"";
const pool=process.env.DATABASE_URL?new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL.includes("localhost")?false:{rejectUnauthorized:false}}):null;
let leaderboardReady=false;
async function ensureLeaderboard(){if(!pool)throw new Error("DATABASE_URL fehlt. Verbinde eine Render-PostgreSQL-Datenbank.");if(!leaderboardReady){await pool.query(`CREATE TABLE IF NOT EXISTS barber_leaderboard (username_key TEXT PRIMARY KEY, username TEXT NOT NULL, level INTEGER NOT NULL DEFAULT 1, money BIGINT NOT NULL DEFAULT 0, rep BIGINT NOT NULL DEFAULT 0, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);leaderboardReady=true;}}
const operatorLimit=rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false});
app.post("/api/operator/verify",operatorLimit,(req,res)=>{
 if(!OPERATOR_KEY)return res.status(503).json({error:"OPERATOR_KEY fehlt in Render Environment."});
 const supplied=String(req.get("x-operator-key")||"");
 const a=Buffer.from(supplied),b=Buffer.from(OPERATOR_KEY);
 if(a.length!==b.length||!a.length||!timingSafeEqual(a,b))return res.status(403).json({error:"OPERATOR_KEY ist falsch."});
 res.json({ok:true});
});
app.get("/",(_req,res)=>res.sendFile(path.join(__dirname,"index.html")));
app.use("/images",express.static(path.join(__dirname,"images"),{index:false,fallthrough:false}));
app.get("/auth-client.js",(_req,res)=>res.sendFile(path.join(__dirname,"auth-client.js")));
app.get("/api/health",(_req,res)=>res.json({ok:true,service:"philipps-barber-shop",leaderboard:!!pool}));
app.get("/api/leaderboard",async(_req,res)=>{try{await ensureLeaderboard();const result=await pool.query("SELECT username,level,money,rep FROM barber_leaderboard ORDER BY level DESC,money DESC,rep DESC,username ASC LIMIT 100");res.json({ok:true,players:result.rows});}catch(error){console.error("Leaderboard load:",error.message);res.status(pool?500:503).json({error:pool?"Bestenliste konnte nicht geladen werden.":"Die globale Bestenliste benötigt noch eine Render-PostgreSQL-Datenbank."});}});
app.post("/api/leaderboard",async(req,res)=>{try{await ensureLeaderboard();const username=String(req.body?.username||"").trim();const usernameKey=username.toLowerCase();const level=Math.max(1,Math.min(100000,Math.floor(Number(req.body?.level)||1)));const money=Math.max(0,Math.min(9000000000000,Math.floor(Number(req.body?.money)||0)));const rep=Math.max(0,Math.min(9000000000000,Math.floor(Number(req.body?.rep)||0)));if(!/^[a-zA-Z0-9_]{3,20}$/.test(username)||usernameKey==="kng_lianus")return res.status(400).json({error:"Ungültiger Spielername."});await pool.query(`INSERT INTO barber_leaderboard(username_key,username,level,money,rep) VALUES($1,$2,$3,$4,$5) ON CONFLICT(username_key) DO UPDATE SET username=EXCLUDED.username,level=GREATEST(barber_leaderboard.level,EXCLUDED.level),money=GREATEST(barber_leaderboard.money,EXCLUDED.money),rep=GREATEST(barber_leaderboard.rep,EXCLUDED.rep),updated_at=NOW()`,[usernameKey,username,level,money,rep]);res.json({ok:true});}catch(error){console.error("Leaderboard update:",error.message);res.status(pool?500:503).json({error:pool?"Bestenliste konnte nicht gespeichert werden.":"DATABASE_URL fehlt."});}});
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:"Serverfehler. Bitte später erneut versuchen."})});
const port=process.env.PORT||10000;
app.listen(port,"0.0.0.0",()=>console.log("Philipps Barber Shop läuft ohne Passkeys auf "+port+(pool?" · globale Bestenliste mit PostgreSQL":" · DATABASE_URL fehlt; Bestenliste nicht aktiv")));
