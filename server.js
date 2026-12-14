import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { timingSafeEqual } from "node:crypto";
import path from "node:path";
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
app.get("/api/health",(_req,res)=>res.json({ok:true,service:"philipps-barber-shop-local"}));
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:"Serverfehler. Bitte später erneut versuchen."})});
const port=process.env.PORT||10000;
app.listen(port,"0.0.0.0",()=>console.log("Philipps Barber Shop läuft ohne Datenbank und ohne Passkeys auf "+port));
