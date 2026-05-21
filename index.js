const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;

// Essential for StackBlitz to allow your VS Code Expo app to communicate across origins
app.use(cors());
app.use(express.json());

// Initialize Supabase Admin Client using Service Role Key (Bypasses RLS safely)
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

// Memory storage for live OTP codes (Key: Phone, Value: { otp, expiresAt })
// In production, this can also be backed up to a dedicated verification table
const otpCache = new Map();

/**
 * STEP 1: REQUEST OTP
 * POST /api/auth/request-otp
 */
app.post('/api/auth/request-otp', async (req, res) => {
  const { phoneNumber } = req.body;

  if (!phoneNumber) {
    return res.status(400).json({ error: 'Phone number is required.' });
  }

  try {
    // 1. Generate a secure, 6-digit verification code
    const generatedOtp = Math.floor(100000 + Math.random() * 900000).toString();
    const expiresAt = Date.now() + 5 * 60 * 1000; // Expires exactly in 5 minutes (Per SRS specification)

    // 2. Cache the OTP with the expiration timestamp
    otpCache.set(phoneNumber, { otp: generatedOtp, expiresAt });

    // 3. SMS Transmission Simulation
    // Log clearly to the StackBlitz console so you can copy/paste the code instantly while testing your frontend
    console.log(`\n=============================================`);
    console.log(`📱 SMS GATEWAY OUTBOUND TO: ${phoneNumber}`);
    console.log(`🔑 YOUR TINDAHUB ONE-TIME PASSWORD IS: ${generatedOtp}`);
    console.log(`⏰ VALID FOR 5 MINUTES`);
    console.log(`=============================================\n`);

    return res.status(200).json({ 
      success: true, 
      message: 'OTP sent successfully to your device.' 
    });
  } catch (error) {
    console.error('Request OTP Error:', error);
    return res.status(500).json({ error: 'Internal system error processing OTP request.' });
  }
});

/**
 * STEP 2: VERIFY OTP & SIGN JWT
 * POST /api/auth/verify-otp
 */
app.post('/api/auth/verify-otp', async (req, res) => {
  const { phoneNumber, otpCode } = req.body;

  if (!phoneNumber || !otpCode) {
    return res.status(400).json({ error: 'Phone number and OTP code are mandatory fields.' });
  }

  try {
    const cachedRecord = otpCache.get(phoneNumber);

    // Validate existence of verification sequence
    if (!cachedRecord) {
      return res.status(400).json({ error: 'No active OTP verification sequence exists for this number.' });
    }

    // Validate expiration timeline
    if (Date.now() > cachedRecord.expiresAt) {
      otpCache.delete(phoneNumber);
      return res.status(400).json({ error: 'OTP has expired. Please request a new sequence.' });
    }

    // Validate string match
    if (cachedRecord.otp !== otpCode.trim()) {
      return res.status(400).json({ error: 'Invalid verification token.' });
    }

    // OTP validated successfully -> Clear verification cache
    otpCache.delete(phoneNumber);

    // Look up or Upsert account records in your pre-existing Supabase table
    // Adjust the table name ('accounts') and column fields ('phone_number') to match your exact 14-table schema configuration
    let { data: account, error: dbError } = await supabase
      .from('accounts') 
      .select('*')
      .eq('phone_number', phoneNumber)
      .single();

    // If account doesn't exist, instantly register them (Merchant Onboarding Provision)
    if (!account) {
      const { data: newAccount, error: createError } = await supabase
        .from('accounts')
        .insert([{ phone_number: phoneNumber }])
        .select()
        .single();

      if (createError) throw createError;
      account = newAccount;
    }

    // Generate custom application layer JWT token for the mobile app
    const sessionToken = jwt.sign(
      { 
        accountId: account.id, 
        phoneNumber: account.phone_number 
      },
      process.env.JWT_SECRET,
      { expiresIn: '30d' } // Extended lifetime session for seamless e-commerce tracking
    );

    return res.status(200).json({
      success: true,
      token: sessionToken,
      account: {
        id: account.id,
        phoneNumber: account.phone_number
      }
    });

  } catch (error) {
    console.error('Verify OTP Error:', error);
    return res.status(500).json({ error: 'Authentication verification failure.' });
  }
});

// Start Microservice Engine
app.listen(PORT, () => {
  console.log(`🚀 TindaHub Auth Service running securely on port ${PORT}`);
});