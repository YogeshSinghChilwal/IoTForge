import express, { NextFunction, Request, Response } from "express";
import cors from "cors";
import { prismaDb } from "@repo/prisma-db/client";
import bcrypt from "bcrypt";
import { z } from "zod";
import jwt from "jsonwebtoken";
import { authenticate } from "./middleware/auth";

const app = express();

// Middlewares
app.use(cors());
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || "my-secret";
const PORT = process.env.API_PORT || 5000;
const SALT_ROUNDS = 10;

// Validating Schemas using Zod

const signupSchema = z.object({
  email: z.email(),
  userName: z.string().max(20).min(3),
  password: z.string().min(8),
});

const loginSchema = z.object({
  email: z.email(),
  password: z.string().min(8),
});

const deviceSchema = z.object({
  name: z.string().min(3),
  type: z.string().min(3),
  userId: z.string(),
});

interface AuthRequest extends Request {
  userId?: string;
}

const errorHandler = (
  err: Error,
  req: Request,
  res: Response,
  next: NextFunction
) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
};

// Signup
app.post("/signup", async (req, res) => {
  try {
    const { email, userName, password } = signupSchema.parse(req.body);

    const existingUser = await prismaDb.user.findUnique({
      where: {
        email,
      },
    });

    if (existingUser) {
      return res.status(409).json({ error: "User Already Exist" });
    }

    const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

    const user = await prismaDb.user.create({
      data: {
        email,
        userName,
        password: hashedPassword,
      },
    });

    const token = jwt.sign({ userId: user.id }, JWT_SECRET, {
      expiresIn: "7d",
    });

    res.status(201).json({ token });
  } catch (error) {
    if (error instanceof z.ZodError) {
      return res.status(400).json({ error: error.message });
    }
    throw error;
  }
});

// Login
app.post("/login", async (req, res) => {
  try {
    const { email, password } = loginSchema.parse(req.body);

    const user = await prismaDb.user.findUnique({
      where: {
        email,
      },
    });

    if (!user) {
      return res.status(401).json({ error: "Invalid Email" });
    }

    const isValidPassword = await bcrypt.compare(password, user.password);

    if (!isValidPassword) {
      return res.status(401).json({ error: "Invalid Password" });
    }

    const token = jwt.sign({ userId: user.id }, JWT_SECRET, {
      expiresIn: "7d",
    });

    res.json(token);
  } catch (error) {
    if (error instanceof z.ZodError) {
      return res.status(400).json({ error: error.message });
    }
    throw error;
  }
});

// Add Device (protected route)
app.post("/device", authenticate, async (req: AuthRequest, res: Response) => {
  try {
    const { name, type, userId } = deviceSchema.parse(req.body);

    // Verify user owns this device or has permission
    if (req.userId !== userId) {
      return res.status(403).json({ error: "Forbidden" });
    }

    const device = await prismaDb.device.create({
      data: { name, type, userId },
    });

    res.status(201).json(device);
  } catch (error) {
    if (error instanceof z.ZodError) {
      return res.status(400).json({ error: error.message });
    }
    throw error;
  }
});

// Get user's devices
app.get("/devices", authenticate, async (req: AuthRequest, res: Response) => {
  try {
    const devices = await prismaDb.device.findMany({
      where: { userId: req.userId },
    });

    res.json(devices);
  } catch (error) {
    throw error;
  }
});

// Health check
app.get("/health", (req: Request, res: Response) => {
  res.json({ status: "ok" });
});

// Apply error handler
app.use(errorHandler);

app.listen(PORT, () => {
  console.log(`API Server running on port ${PORT}`);
});
