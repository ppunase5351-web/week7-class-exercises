const express               =  require('express'),
      expSession            =  require("express-session"),
      app                   =  express(),
      mongoose              =  require("mongoose"),
      passport              =  require("passport"),
      bodyParser            =  require("body-parser"),
      LocalStrategy         =  require("passport-local"),
      passportLocalMongoose =  require("passport-local-mongoose"),
      User                  =  require("./models/user"),
      mongoSanitize         =  require('express-mongo-sanitize'),
      rateLimit             =  require('express-rate-limit'),
      xss                   =  require('xss-clean'),
      helmet                =  require('helmet'),
      { body, validationResult } = require('express-validator');

//Connecting database
mongoose.connect("mongodb://127.0.0.1/auth_demo");

app.use(expSession({
    secret:"mysecret",       //decode or encode session
    resave: false,
    saveUninitialized:true,
    cookie: {
        httpOnly: true,                                  // browser JavaScript cannot read the cookie
        // The slide uses secure: true. A secure cookie is only sent over HTTPS, and
        // express-session will not even set it on plain http://localhost, so login
        // would not stay logged in. It is switched on automatically in production.
        secure: process.env.NODE_ENV === 'production',
        maxAge: 10 * 60 * 1000                           // 10 minutes
    }
}))

passport.serializeUser(User.serializeUser());       //session encoding
passport.deserializeUser(User.deserializeUser());   //session decoding
passport.use(new LocalStrategy(User.authenticate()));
app.set("view engine","ejs");
app.use(bodyParser.urlencoded(
      { extended:true, limit: '10kb' }
))
app.use(passport.initialize());
app.use(passport.session());
app.use(express.static("public"));


//=======================
//      O W A S P
//=======================
// Data Sanitization against NoSQL Injection Attacks
app.use(mongoSanitize());

// Preventing Brute Force & DOS Attacks - Rate Limiting
const limit = rateLimit({
    limit: 100,                  // max requests per window
    windowMs: 60 * 60 * 1000,    // 1 hour of 'ban' / lockout
    message: 'Too many requests' // message to send
});
app.use('/login', limit);        // Setting limiter on specific routes
app.use('/register', limit);

// Preventing DOS Attacks - Body Parser
app.use(express.json({ limit: '10kb' })); // Body limit is 10kb

// Data Sanitization against XSS attacks
app.use(xss());

// Helmet to secure connection and data
app.use(helmet());


//=======================
//  V A L I D A T I O N
//=======================
const registerRules = [
    body('username')
        .trim()
        .isLength({ min: 4, max: 20 })
        .withMessage('Username must be 4 to 20 characters long')
        .bail()
        .matches(/^[A-Za-z0-9_]+$/)
        .withMessage('Username can only contain letters, numbers and underscores'),
    body('password')
        .isStrongPassword({ minLength: 8, minLowercase: 1, minUppercase: 1, minNumbers: 1, minSymbols: 1 })
        .withMessage('Password must be at least 8 characters and include an uppercase letter, a lowercase letter, a number and a symbol'),
    body('email')
        .trim()
        .isEmail()
        .withMessage('Please enter a valid email address'),
    body('phone')
        .optional({ checkFalsy: true })
        .isNumeric()
        .withMessage('Phone number can only contain digits')
];


//=======================
//      R O U T E S
//=======================
app.get("/", (req,res) =>{
    res.render("home");
})
app.get("/userprofile", isLoggedIn, (req,res) =>{
    res.render("userprofile");
})
//Auth Routes
app.get("/login",(req,res)=>{
    res.render("login");
});
app.post("/login",passport.authenticate("local",{
    successRedirect:"/userprofile",
    failureRedirect:"/login"
}),function (req, res){
});
app.get("/register",(req,res)=>{
    res.render("register", { errors: {}, values: {} });
});

app.post("/register", registerRules, (req,res)=>{
    const result = validationResult(req);
    if (!result.isEmpty()) {
        // keep the first error message for each field
        const errors = {};
        result.array().forEach((e) => {
            const field = e.path || e.param;
            if (!errors[field]) { errors[field] = e.msg; }
        });
        return res.render("register", { errors: errors, values: req.body });
    }

    User.register(new User({username: req.body.username,email: req.body.email,phone: req.body.phone}),req.body.password,function(err,user){
        if(err){
            console.log(err);
            const msg = err.name === 'UserExistsError'
                ? 'That username is already taken'
                : 'Registration failed. Please try again.';
            return res.render("register", { errors: { username: msg }, values: req.body });
        }
        passport.authenticate("local")(req,res,function(){
            res.redirect("/login");
        })
    })
})
app.get("/logout",(req,res,next)=>{
    req.logout(function(err){       // Passport 0.6+ needs a callback
        if(err){ return next(err); }
        res.redirect("/");
    });
});
function isLoggedIn(req,res,next) {
    if(req.isAuthenticated()){
        return next();
    }
    res.redirect("/login");
}

//Listen On Server
app.listen(process.env.PORT || 3000,function (err) {
    if(err){
        console.log(err);
    }else {
        console.log("Server Started At Port 3000");
    }
});