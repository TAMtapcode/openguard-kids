import { useCallback, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api.js";
import { LiveBadge, Loading, dur, usePoll, useRealtime, useToast } from "../ui.jsx";

export function useStatus(onEvent = () => {}) {
  const [kids, setKids] = useState(null);
  const [error, setError] = useState("");
  const load = useCallback(() => api("GET", "/api/parent/status")
    .then(r => { setKids(r.children); setError(""); })
    .catch(e => setError(e.message)), []);
  const live = useRealtime(ev => { load(); onEvent(ev); });
  usePoll(load, live ? 15000 : 6000, [live]);
  return [kids, load, live, error];
}

export function ChildCard({ c }) {
  const devices = c.devices || [];
  return (
    <article className="kid-card">
      <div className="kid-head">
        <div className="kid-title">
          <span className="kid-avatar" aria-hidden="true">{c.name.charAt(0).toUpperCase()}</span>
          <h2>{c.name} <small className="muted">· {c.age} tuổi</small></h2>
        </div>
        <Link className="kid-link" to={`/child/${c.id}`}>Quản lý ›</Link>
      </div>
      {devices.length ? devices.map(d => {
        const total = d.used_today_sec + d.remaining_sec;
        const progress = total > 0 ? Math.min(100, Math.round(100 * d.used_today_sec / total)) : 0;
        const locked = d.state === "locked";
        return (
          <div className="dev" key={d.id}>
            <div className="dev-top">
              <b>{d.name}</b>
              <span className={`status-badge ${locked ? "lock" : d.online ? "on" : ""}`}>
                <i className={`dot ${locked ? "lock" : d.online ? "on" : ""}`} />
                {locked ? "Đang nghỉ" : d.online ? "Đang trực tuyến" : "Ngoại tuyến"}
              </span>
            </div>
            <div className="time-meta"><span>Đã dùng hôm nay</span><strong>{dur(d.used_today_sec)}</strong></div>
            <div className={`timebar${progress >= 100 ? " out" : progress >= 80 ? " low" : ""}`}>
              <i style={{ width: `${progress}%` }} />
            </div>
            <div className="time-meta"><span>Còn lại</span><strong>{dur(d.remaining_sec)}</strong></div>
            {!d.policy_ok && <p className="muted">Đang đồng bộ quy định với thiết bị.</p>}
          </div>
        );
      }) : <p className="muted">Chưa kết nối thiết bị nào.</p>}
      {c.pending_requests > 0 && <p className="chip warn">🔔 {c.pending_requests} yêu cầu đang chờ</p>}
    </article>
  );
}

export default function Dashboard() {
  const [kids, refresh, live, error] = useStatus();
  const [name, setName] = useState("");
  const [age, setAge] = useState(9);
  const [saving, setSaving] = useState(false);
  const toast = useToast();

  const addChild = async e => {
    e.preventDefault();
    setSaving(true);
    try {
      await api("POST", "/api/parent/children", { name: name.trim(), age: Number(age) });
      setName("");
      toast("Đã thêm hồ sơ của bé.");
      refresh();
    } catch (e) { toast(e.message, true); }
    finally { setSaving(false); }
  };

  if (!kids && !error) return <Loading />;
  return (
    <>
      <header className="page-head">
        <div className="head-row"><h1>Bảng điều khiển phụ huynh</h1><LiveBadge live={live} /></div>
        <p className="lede">Theo dõi thiết bị và thời gian sử dụng của các con.</p>
      </header>
      {error && <p className="error">{error}</p>}
      {kids && <div className="children">{kids.map(c => <ChildCard key={c.id} c={c} />)}</div>}
      <section className="panel">
        <h2>Thêm hồ sơ của bé</h2>
        <form className="row wrap" onSubmit={addChild}>
          <label>Tên của bé<input value={name} onChange={e => setName(e.target.value)} required maxLength={100} /></label>
          <label>Tuổi<select value={age} onChange={e => setAge(e.target.value)}>{Array.from({ length: 15 }, (_, i) => i + 3).map(n => <option key={n} value={n}>{n}</option>)}</select></label>
          <button className="btn primary" type="submit" disabled={saving}>{saving ? "Đang thêm…" : "Thêm hồ sơ"}</button>
        </form>
      </section>
    </>
  );
}
