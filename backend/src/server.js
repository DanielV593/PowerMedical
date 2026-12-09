require("dotenv").config();

const { createApp } = require("./app");

if (!process.env.JWT_SECRET) {
  console.error("JWT_SECRET es obligatorio. Copia .env.example como .env.");
  process.exit(1);
}

const port = Number(process.env.PORT || 3001);
const app = createApp();
app.listen(port, () => {
  console.log(`PowerMedical disponible en http://localhost:${port}`);
});
