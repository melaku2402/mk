import express from "express";
import mysql from "mysql2/promise";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import cors from "cors";

const app = express();
const port = 3000;
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.get("/", (req, res) => {

  res.send("Server working");
});

const dbConfig={
  host:"localhost",
  user:"pr1user",
  password:"pr1dbpass",
  database :"pr1db"
}

const pool=mysql.createPool(dbConfig)
const dbInit = async()=>{
  const connection =await pool.getConnection();
  await connection.query(`CREATE DATABASE IF NOT EXISTS pr1db${dbConfig.database}`)

  console.log('db is connected');
  
}
app.listen(port, () => {
  console.log(`server run on http://localhost:${port}`);
dbInit();
});
