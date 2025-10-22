import express from "express";
import mysql from "mysql2/promise";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import cors from "cors";
import dotenv, { config } from 'dotenv'
dotenv.config();
const app = express();
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
const JWT_SECRET=process.env.JWT_SECRET;
const port = process.env.PORT

const dbConfig = {
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
};

const pool = mysql.createPool(dbConfig);
const dbInit = async () => {
  try {
    const connection = await pool.getConnection();
    await connection.query(
      `CREATE DATABASE IF NOT EXISTS ${dbConfig.database}`
    );
    await connection.query(`USE ${dbConfig.database}`);
    await connection.query(`CREATE TABLE IF NOT EXISTS users(
        id INT AUTO_INCREMENT PRIMARY KEY ,
         first_name VARCHAR(255) not null,
         last_name VARCHAR(255) not null,
         email VARCHAR (255) not null unique,
         password VARCHAR(255) not null
         )`);
    connection.release();
    console.log("db is connected");
  } catch (error) {
    console.log("db error :" + error);
    return error;
  }
};

app.get("/", (req, res) => {
  res.send("server is working")
});

// More robust email validation
const validEmail = (email) => {
  if (!email || typeof email !== 'string') return false;
  
  const trimmedEmail = email.trim();
  if (trimmedEmail.length > 254) return false; // Email max length
  
  const emailRegex = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
  
  return emailRegex.test(trimmedEmail);
};

app.post("/api/register", async (req, res) => {
  const {first_name, last_name, email, password
}= req.body;
  try {
    if (!first_name || !last_name || !email || !password) {
      return res.status(400).json({ message: "All fields are required" });
    }
    if (password.length < 4) {
      return res
        .status(400)
        .json({ message: "Password must be at least 4  characters long" });
    }
    if (!validEmail(email)) {
      return res.status(400).json({ menubar: "Invalid email Address " });
    }

    const connection = await pool.getConnection();
    const [rows] = await connection.query(
      "SELECT * FROM users WHERE email = ?",
      [email]
    );
    if (rows.length > 0) {
      return res.status(400).json({ message: "Email Already exists" });
    }
    const hashedPassword = await bcrypt.hash(password, 10);
    const [result] = await connection.query(
      "INSERT INTO users (first_name ,last_name ,email,password ) VALUES (?,?,?,?)",
      [first_name, last_name, email, hashedPassword]
    );
    connection.release();
    const token = jwt.sign({ userId: result.insertId, email }, JWT_SECRET, {
      expiresIn: "2h",
    });
    return res.json({
      success: true,
      data: { id: result.insertId, first_name:result.first_name ,last_name:result.last_name, email:result.email, token },
      message: "User Registered Successfully",
    });
  } catch (error) {
    console.log("Error during Registration   :" + error);
    res.status(500).json({ success: false, error: " failed to  Registration  " });
  }
});

app.post("/api/login",async(req,res)=>{
  const {email,password}= req.body;
  try {
   if(!email || !password){
      return res.status(400).json({message:"All fields are required"})
    }
    if(!validEmail(email)){
      return res.status(400).json({message:"Invalid email Address"})
    }
    if (password.length<4){
      res.status(400).json({message:"Password must be at Least 4 characters Long "})
    }
    const connection = await pool.getConnection();
    const [rows ]= await connection.query("SELECT * FROM users WHERE email=?",[email])
     if(rows.length===0){
      return res.status(400).json({message:"User not Found in this email"})
     }
     const user = rows[0];
     const isPasswordValid = await bcrypt.compare(password, user.password);

     if(!isPasswordValid){
      res.status(400).json({message:"Invalid Credentials Password! Please try again"})
     }
     const token = jwt.sign({userId:user.id,email:user.email},JWT_SECRET,{expiresIn:"2h"})
     connection.release();

     res.json({
      success:true ,
      data:{id:user.id,
      first_name:user.first_name,
      last_name:user.last_name,
      email:user.email,
      token

     },message:"User Logged in Successfully"})

  } catch (error) {
    console.log("Error  during Login  :"+error);
    return res.status(500).json({success:false, error:"Failed to Login"})
  }
})

const authenticationMiddleware =(req,res,next)=>
{
  const authHeader= req.headers['authorization'];
  const token = authHeader&& authHeader.split(' ')[1]

  console.log(`${token}? 'Auth token found':'No auth token`);
   console.log(token);
   
    if(!token){
      res.status(401).json({ success:false , message:"Token is Required"})
    }

   jwt.verify(token,JWT_SECRET,(err,user)=>{
      if(err){
        console.log("Token Verification is failed");
        res.status(403).json({success:false,message:"Invalid or Expired Token"})
      }

    })
    req.user= user;
    next();
    
}
app.listen(port, () => {
  console.log(`server run on http://localhost:${port}`);
  dbInit();
});
