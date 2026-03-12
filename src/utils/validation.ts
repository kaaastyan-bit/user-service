import { Request, Response, NextFunction } from 'express';

export const validateRegistration = (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  const { fullName, birthDate, email, password } = req.body;
  const errors: string[] = [];

  if (!fullName) errors.push('Full name is required');
  if (!birthDate) errors.push('Birth date is required');
  if (!email) errors.push('Email is required');
  if (!password) errors.push('Password is required');
  if (password && password.length < 6) {
    errors.push('Password must be at least 6 characters');
  }

  if (errors.length > 0) {
    return res.status(400).json({ errors });
  }

  next();
};

export const validateLogin = (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  const { email, password } = req.body;
  const errors: string[] = [];

  if (!email) errors.push('Email is required');
  if (!password) errors.push('Password is required');

  if (errors.length > 0) {
    return res.status(400).json({ errors });
  }

  next();
};