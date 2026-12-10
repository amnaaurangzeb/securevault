import { useEffect, useRef, useState } from "react";

async function api(url, body) {
  try {
    const res = await fetch(url, body && { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    return { ok: res.ok, data: await res.json() };
  } catch {
    return { ok: false, data: { error: "Backend is not running" } };
  }
}

function CodeRain() {
  const ref = useRef();
  useEffect(() => {
    const c = ref.current, ctx = c.getContext("2d");
    const words = ["404", "AES-256-GCM", "SHA-256", "ENCRYPTED", "0xA3F9", "Ed25519", "ACCESS", "10110"];
    let drops = [];
    const size = () => { c.width = innerWidth; c.height = innerHeight; drops = Array.from({ length: Math.ceil(c.width / 110) }, () => Math.random() * 50); };
    const draw = () => {
      ctx.fillStyle = "rgba(2,6,3,0.15)"; ctx.fillRect(0, 0, c.width, c.height);
      ctx.fillStyle = "#35b52a"; ctx.font = "13px Consolas, monospace";
      drops.forEach((y, i) => {
        ctx.fillText(words[Math.floor(Math.random() * words.length)], i * 110, y * 18);
        drops[i] = y * 18 > c.height ? 0 : y + 1;
      });
    };
    size(); draw(); addEventListener("resize", size);
    const timer = matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : setInterval(draw, 90);
    return () => { clearInterval(timer); removeEventListener("resize", size); };
  }, []);
  return <canvas ref={ref} className="rain" aria-hidden="true" />;
}

export default function App() {
  const [staffScreen, setStaffScreen] = useState(false);
  const [user, setUser] = useState(null);
  const [loans, setLoans] = useState([]);
  const [audit, setAudit] = useState(null);
  const [message, setMessage] = useState("");

  async function load(u) {
    if (!u) return;
    const r = await api("/api/loans");
    if (r.ok) setLoans(r.data);
    if (u.role === "auditor") { const a = await api("/api/audit"); if (a.ok) setAudit(a.data); }
  }

  useEffect(() => { api("/api/me").then((r) => { if (r.ok) { setUser(r.data); setStaffScreen(r.data.role !== "customer"); load(r.data); } }); }, []);

  async function login(e) {
    e.preventDefault();
    const form = e.target;
    const body = Object.fromEntries(new FormData(form));
    if (e.nativeEvent.submitter.value === "register") {
      const r = await api("/api/register", body);
      return setMessage(r.data.message || r.data.error);
    }
    const r = await api("/api/login", body);
    form.reset();
    if (!r.ok) return setMessage(r.data.error);
    setUser(r.data); setMessage(""); load(r.data);
  }

  async function logout() {
    await api("/api/logout", {});
    setUser(null); setLoans([]); setAudit(null); setMessage("");
  }

  async function applyLoan(e) {
    e.preventDefault();
    const form = e.target;
    const d = Object.fromEntries(new FormData(form));
    const r = await api("/api/loans", { ...d, amount: Number(d.amount) });
    setMessage(r.data.message || r.data.error);
    if (r.ok) { form.reset(); load(user); }
  }

  async function decide(id, status) {
    const r = await api(`/api/loans/${id}/decision`, { status });
    setMessage(r.data.message || r.data.error);
    load(user);
  }

  const wrongScreen = user && (user.role === "customer") === staffScreen;

  return (
    <div className={staffScreen ? "staff" : "public"}>
      {staffScreen && <CodeRain />}
      <nav>
        <b>SecureVault {staffScreen ? "security console" : "Micro-Finance"}</b>
        <span>
          {user && <button onClick={logout}>Log out {user.username}</button>}
          <button onClick={() => { setStaffScreen(!staffScreen); setMessage(""); }}>{staffScreen ? "Customer website" : "Staff access"}</button>
        </span>
      </nav>
      <main>
        {message && <p className="card" role="status">{message}</p>}

        {!user && (
          <form className="card narrow" onSubmit={login}>
            <h2>{staffScreen ? "Staff sign in" : "Apply for a small loan"}</h2>
            <input name="username" placeholder="Username" required />
            <input name="password" type="password" placeholder="Password" required />
            <input name="otp" placeholder="MFA code (only if enabled)" inputMode="numeric" />
            <button value="login">Log in</button>
            {!staffScreen && <button value="register">Create account</button>}
          </form>
        )}

        {wrongScreen && <p className="card">{staffScreen ? "Access denied. This area is for staff only." : "You are signed in as staff. Open Staff access."}</p>}

        {user && !wrongScreen && (
          <>
            {user.role === "customer" && (
              <form className="card narrow" onSubmit={applyLoan}>
                <h2>New loan application</h2>
                <input name="cnic" placeholder="Test CNIC (13 digits, no dashes)" required />
                <input name="amount" type="number" placeholder="Amount (PKR)" required />
                <input name="purpose" placeholder="Purpose" required />
                <button>Send application</button>
              </form>
            )}
            <section className="card">
              <h2>{user.role === "customer" ? "My applications" : "Loan requests"}</h2>
              <button onClick={() => load(user)}>Refresh</button>
              {loans.length === 0 ? <p>No applications yet.</p> : (
                <div className="scroll"><table>
                  <thead><tr>
                    {user.role !== "customer" && <th>Customer</th>}
                    <th>Amount</th><th>Purpose</th><th>CNIC</th><th>Status</th>
                    {user.role !== "customer" && <><th>Stored in database as</th><th>Signature</th></>}
                  </tr></thead>
                  <tbody>{loans.map((l) => (
                    <tr key={l.id}>
                      {user.role !== "customer" && <td>{l.customer}</td>}
                      <td>{l.amount}</td><td>{l.purpose}</td><td>{l.cnic}</td>
                      <td>{l.status}{user.role === "officer" && l.status === "pending" && <>
                        <button onClick={() => decide(l.id, "approved")}>Approve</button>
                        <button onClick={() => decide(l.id, "rejected")}>Reject</button></>}</td>
                      {user.role !== "customer" && <><td>{l.stored_as}</td>
                        <td>{l.signature_ok === null ? "Not signed yet" : l.signature_ok ? "Valid" : "INVALID"}</td></>}
                    </tr>))}</tbody>
                </table></div>
              )}
            </section>
            {user.role === "auditor" && audit && (
              <section className="card">
                <h2>Trust ledger</h2>
                <p className={audit.check.ok ? "" : "bad"}>{audit.check.message}</p>
                <div className="scroll"><table>
                  <thead><tr><th>#</th><th>Time</th><th>Who</th><th>Action</th><th>Hash</th></tr></thead>
                  <tbody>{audit.entries.map((a) => (
                    <tr key={a.seq}><td>{a.seq}</td><td>{new Date(a.time).toLocaleString()}</td><td>{a.actor}</td>
                      <td>{a.action}</td><td>{a.hash.slice(0, 16)}...</td></tr>))}</tbody>
                </table></div>
              </section>
            )}
          </>
        )}
      </main>
    </div>
  );
}
