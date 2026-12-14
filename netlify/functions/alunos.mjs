// Recebe os cadastros do app, guarda o diário completo de cada aluno e entrega para o painel do professor.
// Dados ficam no Netlify Blobs (loja "alunos"):
//   aluno/<id>  resumo que aparece no painel
//   dados/<id>  diário completo do aluno (para entrar em outro celular)
//   auth/<id>   PIN (hash) e token de acesso do aluno
//   zap/<num>   índice WhatsApp -> id, usado no login
import { getStore } from "@netlify/blobs";
import { timingSafeEqual, randomBytes, scryptSync } from "node:crypto";

const CAMPOS = ["nome","whatsapp","objetivo","faixa","graus","ultimaGraduacao","equipe","foco",
  "metaJJ","metaForca","metaCardio","treinosTotal","treinosSemana","ultimoTreino","dores14d"];
const NUMEROS = new Set(["metaJJ","metaForca","metaCardio","treinosTotal","treinosSemana"]);
const ID_OK = /^a[a-z0-9]{6,24}$/;
const PIN_OK = /^\d{4,6}$/;
const MAX_FALHAS = 5, BLOQUEIO_MIN = 15;

const loja = () => getStore({ name: "alunos", consistency: "strong" });
const json = (o, status = 200) => Response.json(o, { status, headers: { "cache-control": "no-store" } });

function igual(x, y) {
  const a = Buffer.from(String(x || "")), b = Buffer.from(String(y || ""));
  return a.length > 0 && a.length === b.length && timingSafeEqual(a, b);
}
function senhaOk(req) {
  const certa = Netlify.env.get("PAINEL_SENHA") || "";
  return !!certa && igual(certa, req.headers.get("x-painel-senha"));
}
// Só números, sem o 55 do Brasil e sem zero na frente: "(31) 99999-0000" -> "31999990000"
function nzap(z) {
  let d = String(z || "").replace(/\D/g, "");
  if (d.length >= 12 && d.startsWith("55")) d = d.slice(2);
  return d.replace(/^0+/, "");
}
const zapOk = z => z.length === 10 || z.length === 11;
function hashPin(pin, salt) { return scryptSync(String(pin), salt, 32).toString("hex"); }
function novoPin(auth, pin) {
  auth.salt = randomBytes(16).toString("hex");
  auth.hash = hashPin(pin, auth.salt);
  auth.falhas = 0; auth.bloqueadoAte = 0;
}

async function lerCorpo(req, limite) {
  const txt = await req.text();
  if (txt.length > limite) return { erro: 413 };
  try { return { d: JSON.parse(txt) }; } catch { return { erro: 400 }; }
}

export default async (req) => {
  const store = loja();

  if (req.method === "POST") {
    const { d, erro } = await lerCorpo(req, 2_000_000);
    if (erro) return json({ ok: false }, erro);
    const acao = String(d.acao || "");

    // Login do aluno em qualquer celular: WhatsApp + PIN
    if (acao === "entrar") {
      const zap = nzap(d.zap), pin = String(d.pin || "");
      if (!zapOk(zap) || !PIN_OK.test(pin)) return json({ ok: false, erro: "pin" }, 401);
      const idx = await store.get("zap/" + zap, { type: "json" });
      const auth = idx && await store.get("auth/" + idx.id, { type: "json" });
      if (!auth) return json({ ok: false, erro: "pin" }, 401);
      const agora = Date.now();
      if (auth.bloqueadoAte > agora) return json({ ok: false, erro: "bloq", minutos: Math.ceil((auth.bloqueadoAte - agora) / 60000) }, 429);
      if (!igual(hashPin(pin, auth.salt), auth.hash)) {
        auth.falhas = (auth.falhas || 0) + 1;
        if (auth.falhas >= MAX_FALHAS) { auth.falhas = 0; auth.bloqueadoAte = agora + BLOQUEIO_MIN * 60000; }
        await store.setJSON("auth/" + idx.id, auth);
        return json({ ok: false, erro: auth.bloqueadoAte > agora ? "bloq" : "pin", minutos: BLOQUEIO_MIN }, auth.bloqueadoAte > agora ? 429 : 401);
      }
      if (auth.falhas) { auth.falhas = 0; await store.setJSON("auth/" + idx.id, auth); }
      const [dados, resumo] = await Promise.all([
        store.get("dados/" + idx.id, { type: "json" }),
        store.get("aluno/" + idx.id, { type: "json" }),
      ]);
      return json({ ok: true, id: idx.id, token: auth.token, dados: dados || null, resumo: resumo || null });
    }

    const id = String(d.id || "");
    if (!ID_OK.test(id)) return json({ ok: false }, 400);

    // Painel: professor define um PIN novo para o aluno que esqueceu
    if (acao === "resetpin") {
      if (!senhaOk(req)) return json({ ok: false, erro: "senha" }, 401);
      const pin = String(d.pin || "");
      if (!PIN_OK.test(pin)) return json({ ok: false, erro: "pin_inv" }, 400);
      const auth = await store.get("auth/" + id, { type: "json" });
      if (!auth) return json({ ok: false, erro: "sem_pin" }, 404);
      novoPin(auth, pin);
      await store.setJSON("auth/" + id, auth);
      return json({ ok: true });
    }

    const auth = await store.get("auth/" + id, { type: "json" });
    const tokenOk = auth && igual(auth.token, d.token);

    // App do aluno: cria o PIN, troca o PIN ou atualiza o WhatsApp de acesso
    if (acao === "pin") {
      const zap = nzap(d.zap), pin = String(d.pin || "");
      if (!zapOk(zap)) return json({ ok: false, erro: "zap_inv" }, 400);
      if (pin && !PIN_OK.test(pin)) return json({ ok: false, erro: "pin_inv" }, 400);
      if (auth && !tokenOk) return json({ ok: false, erro: "token" }, 401);
      if (!auth && !pin) return json({ ok: false, erro: "pin_inv" }, 400);

      const idx = await store.get("zap/" + zap, { type: "json" });
      if (idx && idx.id !== id && await store.get("auth/" + idx.id, { type: "json" }))
        return json({ ok: false, erro: "zap" }, 409);

      const novo = auth || { token: randomBytes(24).toString("hex") };
      if (pin) novoPin(novo, pin);
      if (auth && auth.zap && auth.zap !== zap) {
        const velho = await store.get("zap/" + auth.zap, { type: "json" });
        if (velho && velho.id === id) await store.delete("zap/" + auth.zap);
      }
      novo.zap = zap;
      await store.setJSON("auth/" + id, novo);
      await store.setJSON("zap/" + zap, { id });
      const reg = await store.get("aluno/" + id, { type: "json" });
      if (reg && !reg.temPin) { reg.temPin = true; await store.setJSON("aluno/" + id, reg); }
      return json({ ok: true, token: novo.token });
    }

    // App do aluno: guarda o diário completo
    if (acao === "backup") {
      if (!tokenOk) return json({ ok: false, erro: "token" }, 401);
      if (!d.dados || typeof d.dados !== "object" || !Array.isArray(d.dados.logs)) return json({ ok: false }, 400);
      delete d.dados.tk;
      await store.setJSON("dados/" + id, d.dados);
      return json({ ok: true });
    }

    // App do aluno: cria ou atualiza o resumo do painel
    if (JSON.stringify(d).length > 20000 || !String(d.nome || "").trim()) return json({ ok: false }, 400);
    if (auth && !tokenOk) return json({ ok: false, erro: "token" }, 401);
    const antigo = await store.get("aluno/" + id, { type: "json" });
    const agora = new Date().toISOString();
    const reg = { id, atualizadoEm: agora, temPin: !!auth };
    for (const c of CAMPOS) {
      const v = d[c];
      reg[c] = NUMEROS.has(c) ? (Number(v) || 0) : String(v ?? "").slice(0, 500);
    }
    const cad = Date.parse(d.cadastradoEm || "");
    reg.cadastradoEm = antigo?.cadastradoEm || (isNaN(cad) ? agora : new Date(cad).toISOString());
    await store.setJSON("aluno/" + id, reg);
    return json({ ok: true });
  }

  // Painel do professor: lista (GET) e remove (DELETE), só com a senha
  if (!senhaOk(req)) return json({ ok: false, erro: "senha" }, 401);

  if (req.method === "DELETE") {
    const id = new URL(req.url).searchParams.get("id") || "";
    if (!ID_OK.test(id)) return json({ ok: false }, 400);
    await store.delete("aluno/" + id);
    return json({ ok: true });
  }

  const { blobs } = await store.list({ prefix: "aluno/" });
  const alunos = (await Promise.all(blobs.map(b => store.get(b.key, { type: "json" })))).filter(Boolean);
  return json({ ok: true, alunos });
};

export const config = {
  path: "/api/alunos",
  method: ["GET", "POST", "DELETE"],
  rateLimit: { action: "rate_limit", aggregateBy: ["ip", "domain"], windowSize: 60, windowLimit: 60 },
};
