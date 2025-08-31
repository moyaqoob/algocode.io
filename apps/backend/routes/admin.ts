import bcrypt from "bcrypt";
import { client } from "db/client";
import { Router } from "express";
import jwt from "jsonwebtoken";

const router = Router();
router.post("/signup", async (req, res) => {
  const { email, password, role } = req.body;
  const userExists = await client.user.findUnique({
    where: {
      email: email,
    },
  });
  

  if (userExists) {
    return res
      .json({
        message: "user exists, please sign in",
      })
      .status(404);
  }

  if(role !=="Admin"){
    return res.status(404).json({message:"only admins can access this page"})
  }


  const hashPassword = await bcrypt.hash(password, 10);

  await client.user.create({
    data: {
      email,
      password: hashPassword,
      role,
    },
  });

  return res.status(200).json({
    message: "user created successfully",
  });
});

router.post("/signin", async (req, res) => {
  const { email, password, role } = req.body;
  const user = await client.user.findUnique({
    where: {
      email: email,
    },
  });

  const decryptpassword = await bcrypt.compare(password, user?.password!);

  if (!decryptpassword) {
    res.status(404).json({
      message: "the password does not match ",
    });
  }

  if(role && user?.role != role){
     return res.status(404).json({message:"only admins can access"})
  }

  const token = jwt.sign(
    {
      id: user?.id,
      role: user?.role,
    },
    process.env.JWT_SECRET!,
    {
      expiresIn: "1h",
    }
  );

  res.status(200).json({
    message: "signed in successfully",
    token,
    role:user?.role
  });
});

export default router;
