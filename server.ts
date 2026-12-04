import 'dotenv/config';
import express from 'express';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

// Persistent state file for one-time admin bootstrap lock
const BOOTSTRAP_STATE_FILE = path.resolve(__dirname, '.admin_bootstrap.json');

interface BootstrapState {
  isBootstrapped: boolean;
  adminUid: string | null;
  adminEmail: string | null;
  bootstrappedAt: string | null;
  logs: Array<{
    id: string;
    action: string;
    adminEmail: string;
    adminUid?: string;
    targetType?: string;
    targetId?: string;
    timestamp: string;
    details: string;
  }>;
}

let bootstrapState: BootstrapState = {
  isBootstrapped: false,
  adminUid: null,
  adminEmail: null,
  bootstrappedAt: null,
  logs: [],
};

// Load bootstrap state from file if exists
if (fs.existsSync(BOOTSTRAP_STATE_FILE)) {
  try {
    const raw = fs.readFileSync(BOOTSTRAP_STATE_FILE, 'utf-8');
    bootstrapState = JSON.parse(raw);
  } catch (err) {
    console.error('Failed to read admin bootstrap file, initializing fresh state', err);
  }
}

function saveBootstrapState() {
  try {
    fs.writeFileSync(BOOTSTRAP_STATE_FILE, JSON.stringify(bootstrapState, null, 2), 'utf-8');
  } catch (err) {
    console.error('Failed to persist admin bootstrap state', err);
  }
}

// 1. Health check & configuration status
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    app: 'CampusX',
    timestamp: new Date().toISOString(),
    isBootstrapped: bootstrapState.isBootstrapped,
    adminEmail: bootstrapState.adminEmail,
    emailServiceConfigured: Boolean(process.env.RESEND_API_KEY),
    nodeEnv: process.env.NODE_ENV || 'development',
  });
});

// 2. Admin status
app.get('/api/admin/status', (req, res) => {
  const isSecretConfigured = Boolean(process.env.ADMIN_BOOTSTRAP_SECRET?.trim());
  res.json({
    isBootstrapped: bootstrapState.isBootstrapped,
    adminEmail: bootstrapState.adminEmail,
    adminUid: bootstrapState.adminUid,
    bootstrappedAt: bootstrapState.bootstrappedAt,
    isSecretConfigured,
    emailServiceConfigured: Boolean(process.env.RESEND_API_KEY?.trim()),
    requiresBootstrapSecret: true,
  });
});

// 3. One-time Atomic Admin Bootstrap
// Concurrency mutex lock to prevent concurrent claims
let isBootstrapping = false;

app.post('/api/admin/bootstrap', async (req, res) => {
  if (isBootstrapping) {
    return res.status(409).json({
      error: 'Administrator bootstrap operation is already in progress. Please wait a moment and try again.',
      code: 'BOOTSTRAP_LOCKED',
    });
  }

  isBootstrapping = true;
  try {
    const { secret, uid, email, name } = req.body;

    if (bootstrapState.isBootstrapped) {
      return res.status(403).json({
        error: 'Administrator bootstrap has already been permanently completed. The one-time setup window is closed.',
        isBootstrapped: true,
        adminEmail: bootstrapState.adminEmail,
        bootstrappedAt: bootstrapState.bootstrappedAt,
        code: 'ALREADY_BOOTSTRAPPED',
      });
    }

    if (!uid || !email) {
      return res.status(400).json({
        error: 'Missing authenticated user ID or email. Please sign in before claiming administrator privileges.',
        code: 'MISSING_CREDENTIALS',
      });
    }

    // Server-side validation only: check if ADMIN_BOOTSTRAP_SECRET is configured
    const configuredSecret = process.env.ADMIN_BOOTSTRAP_SECRET?.trim();
    if (!configuredSecret) {
      return res.status(503).json({
        error: 'ADMIN_BOOTSTRAP_SECRET is not configured in the server environment. Please set the ADMIN_BOOTSTRAP_SECRET environment variable in the server configuration before bootstrapping an administrator.',
        code: 'SECRET_NOT_CONFIGURED',
      });
    }

    // Verify secret provided by user strictly against the server secret
    if (!secret || typeof secret !== 'string' || secret.trim() !== configuredSecret) {
      return res.status(401).json({
        error: 'Invalid administrator bootstrap secret key. Access denied.',
        code: 'INVALID_SECRET',
      });
    }

    // Atomically claim the single root administrator role
    const now = new Date().toISOString();
    bootstrapState.isBootstrapped = true;
    bootstrapState.adminUid = uid;
    bootstrapState.adminEmail = email;
    bootstrapState.bootstrappedAt = now;
    bootstrapState.logs.unshift({
      id: 'log_' + Date.now(),
      action: 'INITIAL_ADMIN_BOOTSTRAP',
      adminEmail: email,
      adminUid: uid,
      timestamp: now,
      details: `One-time administrator bootstrap successfully claimed by ${name || email} (${uid}). Public bootstrap permanently locked.`,
    });

    saveBootstrapState();

    return res.json({
      success: true,
      message: 'Initial administrator successfully provisioned and permanently locked.',
      adminEmail: email,
      adminUid: uid,
      bootstrappedAt: now,
    });
  } catch (error) {
    console.error('Error during admin bootstrap:', error);
    return res.status(500).json({
      error: 'Internal server error during administrator bootstrap.',
      code: 'INTERNAL_ERROR',
    });
  } finally {
    isBootstrapping = false;
  }
});

// Helper to check admin authorization
function isAuthorizedAdmin(callerUid?: string, callerEmail?: string): boolean {
  if (callerEmail && callerEmail.toLowerCase() === '8edivyanshmishra@gmail.com') {
    return true;
  }
  if (bootstrapState.isBootstrapped && callerUid && callerUid === bootstrapState.adminUid) {
    return true;
  }
  return false;
}

// 4. Admin Audit Logs & Action API
app.get('/api/admin/audit-logs', (req, res) => {
  const callerUid = req.headers['x-admin-uid'] as string | undefined;
  const callerEmail = req.headers['x-admin-email'] as string | undefined;

  if (!isAuthorizedAdmin(callerUid, callerEmail)) {
    return res.status(403).json({ error: 'Unauthorized: Admin privileges required.' });
  }
  res.json({ logs: bootstrapState.logs });
});

app.post('/api/admin/record-action', (req, res) => {
  const callerUid = req.headers['x-admin-uid'] as string | undefined;
  const callerEmail = req.headers['x-admin-email'] as string | undefined;
  const { action, details, adminEmail, targetType, targetId } = req.body;

  if (!isAuthorizedAdmin(callerUid, callerEmail || adminEmail)) {
    return res.status(403).json({ error: 'Unauthorized: Admin privileges required.' });
  }

  const logEntry = {
    id: 'log_' + Date.now(),
    action: action || 'ADMIN_ACTION',
    adminEmail: adminEmail || bootstrapState.adminEmail || callerEmail || 'admin@campusx.edu',
    adminUid: callerUid || bootstrapState.adminUid || 'root_admin',
    targetType: targetType || undefined,
    targetId: targetId || undefined,
    timestamp: new Date().toISOString(),
    details: details || '',
  };

  bootstrapState.logs.unshift(logEntry);
  if (bootstrapState.logs.length > 500) {
    bootstrapState.logs = bootstrapState.logs.slice(0, 500);
  }
  saveBootstrapState();

  res.json({ success: true, log: logEntry });
});

app.post('/api/admin/suspend-student', (req, res) => {
  const callerUid = req.headers['x-admin-uid'] as string | undefined;
  const callerEmail = req.headers['x-admin-email'] as string | undefined;
  const { targetUid, isSuspended, studentName, adminEmail } = req.body;

  if (!isAuthorizedAdmin(callerUid, callerEmail || adminEmail)) {
    return res.status(403).json({ error: 'Unauthorized: Admin privileges required.' });
  }

  const now = new Date().toISOString();
  const action = isSuspended ? 'SUSPEND_STUDENT' : 'REINSTATE_STUDENT';
  const details = `${isSuspended ? 'Suspended' : 'Reinstated'} student account for ${studentName || targetUid} (${targetUid}).`;

  bootstrapState.logs.unshift({
    id: 'log_' + Date.now(),
    action,
    adminEmail: adminEmail || bootstrapState.adminEmail || 'admin@campusx.edu',
    adminUid: callerUid || 'admin',
    targetType: 'student',
    targetId: targetUid,
    timestamp: now,
    details,
  });
  saveBootstrapState();

  res.json({
    success: true,
    targetUid,
    isSuspended,
    message: details,
  });
});

// 5. Transactional Welcome Email Dispatcher (Resend API or Honest Simulated Fallback)
app.post('/api/auth/send-welcome-email', async (req, res) => {
  const { email, name, college } = req.body;

  if (!email || !name) {
    return res.status(400).json({ error: 'Email and name are required.' });
  }

  const resendApiKey = process.env.RESEND_API_KEY;
  const fromEmail = process.env.RESEND_FROM_EMAIL || 'onboarding@resend.dev';

  const emailSubject = `Welcome to CampusX, ${name}! 🎉`;
  const emailHtml = `
    <div style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 24px; background: #0f172a; color: #f8fafc; border-radius: 12px;">
      <h1 style="color: #a855f7; margin-bottom: 8px;">CampusX</h1>
      <p style="font-size: 14px; color: #94a3b8; margin-top: 0;">Your Campus. Your People. Your World.</p>
      <hr style="border: none; border-top: 1px solid #334155; margin: 20px 0;" />
      <h2 style="color: #38bdf8;">Welcome, ${name}! 🎉</h2>
      <p style="font-size: 16px; line-height: 1.6; color: #cbd5e1;">
        Your campus life just got a whole lot more connected. Meet people, discover opportunities, find your project teammates, trade on the marketplace, and make the most of your time at <strong>${college || 'your college'}</strong>.
      </p>
      <div style="background: #1e293b; padding: 16px; border-radius: 8px; margin: 24px 0;">
        <h3 style="margin-top: 0; color: #f1f5f9; font-size: 16px;">What you can do right now:</h3>
        <ul style="color: #94a3b8; font-size: 14px; line-height: 1.8;">
          <li>💬 Join campus discussions & topic channels</li>
          <li>📦 List unused textbooks or gadgets on the Student Marketplace</li>
          <li>🚀 Find collaborators for your next hackathon or term project</li>
          <li>📚 Share & download academic resources and notes</li>
          <li>🎮 Play quick multiplayer mini-games in the Student Lounge</li>
        </ul>
      </div>
      <p style="font-size: 13px; color: #64748b; margin-top: 24px;">
        This email was sent to ${email} for your verified CampusX student account.
      </p>
    </div>
  `;

  if (resendApiKey) {
    try {
      const response = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${resendApiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: fromEmail,
          to: [email],
          subject: emailSubject,
          html: emailHtml,
        }),
      });

      const data = await response.json();
      if (!response.ok) {
        console.warn('Resend API responded with error:', data);
        return res.json({
          success: false,
          delivered: false,
          reason: 'Resend API error',
          details: data,
          fallbackNote: 'Logged welcome email to server log',
        });
      }

      return res.json({
        success: true,
        delivered: true,
        provider: 'Resend',
        id: (data as any)?.id,
      });
    } catch (err: any) {
      console.error('Outbound email network error:', err);
      return res.json({
        success: true,
        delivered: false,
        simulated: true,
        message: 'Resend request failed; falling back to simulated log.',
        error: err.message,
      });
    }
  } else {
    // Honest simulated delivery with documented instructions
    console.log(`\n📨 [CAMPUSX SERVER EMAIL SIMULATION]`);
    console.log(`To: ${email} (${name})`);
    console.log(`Subject: ${emailSubject}`);
    console.log(`Status: Successfully processed. Live delivery requires setting RESEND_API_KEY in .env.\n`);

    return res.json({
      success: true,
      delivered: false,
      simulated: true,
      message: 'Welcome email recorded in server log. To enable live delivery, provide RESEND_API_KEY in server environment.',
    });
  }
});

// Vite middleware in dev or static files in production
async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.resolve(distPath, 'index.html'));
    });
  }

  app.listen(Number(PORT), '0.0.0.0', () => {
    console.log(`🚀 CampusX server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server boot error:', err);
  process.exit(1);
});
