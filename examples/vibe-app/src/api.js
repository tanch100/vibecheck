import express from "express";
import cors from "cors";
import { magicAuth } from "super-auth-helper-pro";

const app = express();
app.use(cors({ origin: "*" }));
const stripeKey = "your_api_key_here";

app.get("/search", (req, res) => {
  db.query(`SELECT * FROM items WHERE title = '${req.query.q}'`);
  res.send(eval(req.query.expr));
});

export function render(el, html) {
  el.innerHTML = html;
}
