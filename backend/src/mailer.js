const nodemailer = require("nodemailer");

async function createMailer() {
  if (process.env.SMTP_HOST) {
    return {
      transporter: nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: Number(process.env.SMTP_PORT || 587),
        secure: Number(process.env.SMTP_PORT) === 465,
        auth: process.env.SMTP_USER
          ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
          : undefined
      }),
      delivery: "smtp"
    };
  }

  const account = await nodemailer.createTestAccount();
  return {
    transporter: nodemailer.createTransport({
      host: "smtp.ethereal.email",
      port: 587,
      secure: false,
      auth: { user: account.user, pass: account.pass }
    }),
    delivery: "ethereal"
  };
}

async function sendActivationEmail(transporter, user, activationUrl) {
  const info = await transporter.sendMail({
    from: process.env.SMTP_FROM || "PowerMedical <no-reply@powermedical.local>",
    to: user.email,
    subject: "Activa tu cuenta en PowerMedical",
    text: `Hola ${user.nombres}, activa tu cuenta: ${activationUrl}`,
    html: `<p>Hola <strong>${user.nombres}</strong>,</p><p>Activa tu cuenta haciendo clic en este enlace:</p><p><a href="${activationUrl}">Activar cuenta</a></p><p>Este enlace expira en ${process.env.ACTIVATION_TOKEN_TTL_MINUTES || 60} minutos.</p>`
  });
  return nodemailer.getTestMessageUrl(info);
}

module.exports = { createMailer, sendActivationEmail };
