import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { timingSafeEqual } from "node:crypto";
import path from "node:path";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const __dirname=path.dirname(fileURLToPath(import.meta.url));
const app=express();
app.set("trust proxy",1);
app.use(helmet({contentSecurityPolicy:false,crossOriginEmbedderPolicy:false}));
app.use(express.json({limit:"20kb"}));
const OPERATOR_KEY=process.env.OPERATOR_KEY||"";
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
const SHOP_FILE=path.join(__dirname,"shop-config.json");
const defaultShopConfig={items:[]};
async function readShopConfig(){try{return JSON.parse(await readFile(SHOP_FILE,"utf8"))}catch{return defaultShopConfig}}
app.get("/api/shop-config",async(_req,res)=>{const config=await readShopConfig();res.set("Cache-Control","no-store");res.json(config)});
app.put("/api/shop-config",async(req,res)=>{
 const items=req.body?.items;
 if(!Array.isArray(items)||items.length>150)return res.status(400).json({error:"Ungültige Shop-Daten."});
 const clean=items.map(x=>({id:String(x.id||"").slice(0,100),name:String(x.name||"").slice(0,80),price:Math.max(0,Math.floor(Number(x.price)||0)),level:Math.max(1,Math.floor(Number(x.level)||1)),desc:String(x.desc||"").slice(0,300),...(x.toolKey?{toolKey:String(x.toolKey).slice(0,40)}:{})}));
 await writeFile(SHOP_FILE,JSON.stringify({items:clean,updatedAt:Date.now()}),"utf8");
 res.json({ok:true});
});
app.get("/api/health",(_req,res)=>res.json({ok:true,service:"philipps-barber-shop"}));
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:"Serverfehler. Bitte später erneut versuchen."})});
const port=process.env.PORT||10000;
app.listen(port,"0.0.0.0",()=>console.log("Philipps Barber Shop läuft ohne Passkeys auf "+port));
