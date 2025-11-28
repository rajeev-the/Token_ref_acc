const express = require('express');
const jwt = require('jsonwebtoken')
 
const app = express();

app.use(express.json());

require('dotenv').config();


let refreshtokens = [];



//generate Access Token (for short time)
const generateAccessToken= (user)=>{
    return jwt.sign(user,process.env.ACCESS_TOKEN_SECRET,{expiresIn:'15m'})
}

//generate Refresh Token (for Long time)

const generateRefreshToken = (user)=>{
    const reftokens = jwt.sign(user,process.env.ACCESS_TOKEN_SECRET,{expiresIn:'7d'})
     refreshtokens.push(reftokens);
     return reftokens;
}

//middleware to authenticate token

const authenticateToken = (req,res,next)=>{
    const authHeader = req.headers['authorization'];
    const token = authHeader &&  authHeader.split(' ')[1];
    if(token==null) return res.sendStatus(401);

    jwt.verify(token,process.env.ACCESS_TOKEN_SECRET,(err,user)=>{
        if(err) return res.sendStatus(403);
        req.user = user;
        next();
    })
}


//login route

app.post('login',(req,res)=>{
    const {username} = req.body;
    const User = {name:username};
    const accestoken = generateAccessToken(User);
    const refreshtoken = generateRefreshToken(User);
    res.json({accestoken,refreshtoken});
})

// this is protect Route only token can access this route
app.get('protected',authenticateToken,(req,res)=>{
    res.json({
        message:"This is Protected Data",
        user:req.user
    })
})

//token rotutes get generated new access token 

app.post('token',(req,res)=>{
    const {token} = req.body;
    if(token==null) return res.sendStatus(401);
    if(!refreshtokens.includes(token)) return res.sendStatus(403);
    jwt.verify(token,process.env.ACCESS_TOKEN_SECRET,(err,user)=>{
        if(err) return res.sendStatus(403);
        const accessToken = generateAccessToken(user);
        res.json({accessToken:accessToken});
    })
})

//logout route

app.delete('logout',(req,res)=>{
    const {token} = req.body;
    refreshtokens = refreshtokens.filter(t=>t!==token);
    res.sendStatus(204);
    res.json({
        message:"User Logged Out Successfully"
    });

});


app.get('/', (req, res) => {
    res.send('Hello World');
});

console.log(process.env.PORT);

const PORT = process.env.PORT || 8080;

app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
});



// ----> we store the refresh token in database or in memory (here we store in memory) || and we can aslo stored in cookies (client side )  <---- // 
//  and access token  is stored  in client side (local storage)