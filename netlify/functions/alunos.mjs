// Recebe os cadastros do app e entrega para o painel do professor.
// Dados ficam no Netlify Blobs (loja "alunos"), uma entrada por aluno.
import { getStore } from "@netlify/blobs";
import { timingSafeEqual } from "node:crypto";

const CAMPOS = ["nome","whatsapp","objetivo","faixa","graus","ultimaGraduacao","equipe","foco",
  "metaJJ","metaForca","metaCardio","treinosTotal","treinosSemana","ultimoTreino","dores14d"];
const NUMEROS = new Set(["metaJJ","metaForca","metaCardio","treinosTotal","treinosSemana"]);

const loja = () => getStore({ name: "alunos", consistency: "strong" });
const json = (o, status = 200) => Response.json(o, { status, headers: { "cache-control": "no-store" } });

function senhaOk(req) {
  const certa = Netlify.env.get("PAINEL_SENHA") || "";
  const dada = req.headers.get("x-painel-senha") || "";
  if (!certa) return false;
  const a = Buffer.from(certa), b = Buffer.from(dada);
  return a.length === b.length && timingSafeEqual(a, b);
}

export default async (req) => {
  // App do aluno: cria ou atualiza o cadastro
  if (req.method === "POST") {
    const txt = await req.text();
    if (txt.length > 20000) return json({ ok: false }, 413);
    let d;
    try { d = JSON.parse(txt); } catch { return json({ ok: false }, 400); }
    const id = String(d.id || "");
    if (!/^a[a-z0-9]{6,24}$/.test(id) || !String(d.nome || "").trim()) return json({ ok: false }, 400);

    const store = loja(), chave = "aluno/" + id;
    const antigo = await store.get(chave, { type: "json" });
    const agora = new Date().toISOString();
    const reg = { id, atualizadoEm: agora };
    for (const c of CAMPOS) {
      const v = d[c];
      reg[c] = NUMEROS.has(c) ? (Number(v) || 0) : String(v ?? "").slice(0, 500);
    }
    const cad = Date.parse(d.cadastradoEm || "");
    reg.cadastradoEm = antigo?.cadastradoEm || (isNaN(cad) ? agora : new Date(cad).toISOString());
    await store.setJSON(chave, reg);
    return json({ ok: true });
  }

  // Painel do professor: lista (GET) e remove (DELETE), só com a senha
  if (!senhaOk(req)) return json({ ok: false, erro: "senha" }, 401);
  const store = loja();

  if (req.method === "DELETE") {
    const id = new URL(req.url).searchParams.get("id") || "";
    if (!/^a[a-z0-9]{6,24}$/.test(id)) return json({ ok: false }, 400);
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
