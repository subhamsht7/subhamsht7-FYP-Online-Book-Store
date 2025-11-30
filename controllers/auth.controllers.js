import User, { findOne } from '../models/user';
import { hash } from 'bcryptjs';
import { sign, verify } from 'jsonwebtoken';
import { createTransport } from 'nodemailer';
require('dotenv').config();

// Email Transporter
const transporter = createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

//  Register User and Send Verification Email
export async function registerUser(req, res) {
  try {
    const { name, email, password } = req.body;

    const existingUser = await findOne({ email });
    if (existingUser) return res.status(400).json({ msg: 'Email already exists' });

    const hashedPassword = await hash(password, 10);
    const verificationToken = sign({ email }, process.env.JWT_SECRET, { expiresIn: '1d' });

    const newUser = new User({
      name,
      email,
      password: hashedPassword,
      verificationToken
    });

    await newUser.save();

    const verifyLink = `${process.env.BASE_URL}/api/auth/verify/${verificationToken}`;

    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'Verify Your Email - Online Book Store',
      html: `<h2>Hello ${name},</h2>
             <p>Click below to verify your email:</p>
             <a href="${verifyLink}">Verify Email</a>`
    });

    res.status(200).json({ msg: 'Verification email sent!' });
  } catch (error) {
    res.status(500).json({ msg: 'Error registering user', error });
  }
}

//  Verify Email
export async function verifyEmail(req, res) {
  try {
    const { token } = req.params;
    const decoded = verify(token, process.env.JWT_SECRET);
    const user = await findOne({ email: decoded.email });

    if (!user) return res.status(400).json({ msg: 'Invalid token' });

    user.verified = true;
    user.verificationToken = null;
    await user.save();

    res.status(200).json({ msg: 'Email verified successfully!' });
  } catch (error) {
    res.status(400).json({ msg: 'Invalid or expired token', error });
  }
}
