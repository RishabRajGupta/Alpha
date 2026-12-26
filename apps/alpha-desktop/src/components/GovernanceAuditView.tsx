import { useEffect, useState } from "react";
import type { AuditReport, BranchItem, CrItem, PolicyInfo } from "../types/alpha";

interface Props {
  crs: CrItem[];
  branches: BranchItem[];
  audit: AuditReport | null;
  policy: PolicyInfo | null;
  busy: boolean;
  onRefreshPolicy: () => Promise<void>;
  onAddMember: (
    nodeId: string,
    displayName: string,
    role: string,
    teams: string[],
    branchScopes: string[]
  ) => Promise<void>;
  onRemoveMember: (nodeId: string) => Promise<void>;
  onCreateTeam: (name: string, leadNodeId: string, allowedBranchPatterns: string[]) => Promise<void>;
  onProtectBranch: (
    pattern: string,
    requiredRoleToPush: string,
    minApprovals: number,
    allowedTeams: string[]
  ) => Promise<void>;
  onCreateCr: (title: string, branch: string) => Promise<void>;
  onApproveCr: (crId: string) => Promise<void>;
  onMergeCheckCr: (crId: string) => Promise<void>;
  onVerifyAudit: () => Promise<void>;
}

type TeamTab = "members" | "teams" | "rules" | "approvals" | "activity";

const TABS: Array<{ id: TeamTab; label: string }> = [
  { id: "members", label: "Members" },
  { id: "teams", label: "Teams" },
  { id: "rules", label: "Branch rules" },
  { id: "approvals", label: "Approvals" },
  { id: "activity", label: "Activity" },
];

export function GovernanceAuditView({
  crs,
  branches,
  audit,
  policy,
  busy,
  onRefreshPolicy,
  onAddMember,
  onRemoveMember,
  onCreateTeam,
  onProtectBranch,
  onCreateCr,
  onApproveCr,
  onMergeCheckCr,
  onVerifyAudit,
}: Props) {
  const [tab, setTab] = useState<TeamTab>("members");
  const [title, setTitle] = useState("");
  const [branch, setBranch] = useState(branches[0]?.name ?? "main");

  const [memberNodeId, setMemberNodeId] = useState("");
  const [memberName, setMemberName] = useState("");
  const [memberRole, setMemberRole] = useState("Writer");
  const [memberTeam, setMemberTeam] = useState("");
  const [memberBranches, setMemberBranches] = useState("");

  const [teamName, setTeamName] = useState("");
  const [teamLead, setTeamLead] = useState("");
  const [teamBranches, setTeamBranches] = useState("team/*");

  const [rulePattern, setRulePattern] = useState("main");
  const [ruleRole, setRuleRole] = useState("Lead");
  const [ruleMinApprovals, setRuleMinApprovals] = useState(2);
  const [ruleTeams, setRuleTeams] = useState("");

  useEffect(() => {
    if (!policy) {
      void onRefreshPolicy();
    }
  }, [policy, onRefreshPolicy]);

  const submitCr = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || busy) return;
    await onCreateCr(title.trim(), branch);
    setTitle("");
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
          borderBottom: "1px solid var(--border-hairline)",
          paddingBottom: 12,
        }}
      >
        <div className="seg-tabs" role="tablist" aria-label="Team sections">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={tab === t.id}
              className={`seg-tab ${tab === t.id ? "active" : ""}`}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          {policy && (
            <span className="pill pill-emerald mono" style={{ fontSize: 11 }}>
              Policy v{policy.version} · {policy.myRole}
            </span>
          )}
          <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={onRefreshPolicy}>
            Refresh
          </button>
        </div>
      </div>

      {tab === "members" && (
        <section className="card">
          <div>
            <h2 className="card-title">Members</h2>
            <p className="card-subtitle">
              Add collaborators by Device ID and assign their role and branch access
            </p>
          </div>

          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!memberNodeId.trim() || busy) return;
              await onAddMember(
                memberNodeId.trim(),
                memberName.trim(),
                memberRole,
                memberTeam.split(",").map((s) => s.trim()).filter(Boolean),
                memberBranches.split(",").map((s) => s.trim()).filter(Boolean)
              );
              setMemberNodeId("");
              setMemberName("");
              setMemberTeam("");
              setMemberBranches("");
            }}
            style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}
          >
            <input
              className="input mono"
              placeholder="Person's Device ID"
              value={memberNodeId}
              onChange={(e) => setMemberNodeId(e.target.value)}
              required
            />
            <input
              className="input"
              placeholder="Display name"
              value={memberName}
              onChange={(e) => setMemberName(e.target.value)}
            />
            <select
              className="branch-select"
              value={memberRole}
              onChange={(e) => setMemberRole(e.target.value)}
            >
              <option value="Owner">Owner</option>
              <option value="Lead">Lead</option>
              <option value="Writer">Writer</option>
              <option value="Reader">Reader</option>
            </select>
            <input
              className="input"
              placeholder="Team (optional, e.g. backend)"
              value={memberTeam}
              onChange={(e) => setMemberTeam(e.target.value)}
            />
            <input
              className="input mono"
              style={{ gridColumn: "1 / -1" }}
              placeholder="Branch scopes (optional, e.g. main, team/backend/*)"
              value={memberBranches}
              onChange={(e) => setMemberBranches(e.target.value)}
            />
            <button
              type="submit"
              className="btn btn-primary"
              style={{ gridColumn: "1 / -1" }}
              disabled={busy || !memberNodeId.trim()}
            >
              Add Member / Update Role
            </button>
          </form>

          <div className="list-stack" style={{ maxHeight: 360, overflowY: "auto" }}>
            {!policy ? (
              <div className="empty-state">Loading repository members…</div>
            ) : policy.members.length === 0 ? (
              <div className="empty-state">
                No collaborators added yet. Paste a collaborator&apos;s Device ID above to grant access.
              </div>
            ) : (
              policy.members.map((m) => (
                <div key={m.nodeId} className="list-row" style={{ alignItems: "center", gap: 10 }}>
                  <div
                    style={{
                      width: 28,
                      height: 28,
                      borderRadius: "50%",
                      background: "var(--accent-bg)",
                      border: "1px solid rgba(99, 102, 241, 0.35)",
                      color: "#a5b4fc",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      fontSize: 11,
                      fontWeight: 600,
                      flexShrink: 0,
                    }}
                  >
                    {(m.displayName || "M").slice(0, 1).toUpperCase()}
                  </div>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                      <span style={{ fontWeight: 600, fontSize: 12.5 }}>{m.displayName || "Member"}</span>
                      <span className="pill pill-emerald" style={{ fontSize: 10 }}>{m.role}</span>
                      {m.teams.map((t) => (
                        <span key={t} className="pill" style={{ fontSize: 10 }}>{t}</span>
                      ))}
                      {m.branchScopes.map((b) => (
                        <span key={b} className="pill mono" style={{ fontSize: 10 }}>{b}</span>
                      ))}
                    </div>
                    <div className="mono truncate" style={{ fontSize: 11, color: "var(--text-muted)" }} title={m.nodeId}>
                      {m.nodeId.slice(0, 18)}…
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: 6 }} className="shrink-0">
                    <select
                      className="branch-select"
                      style={{ fontSize: 11, padding: "2px 6px" }}
                      value={m.role}
                      disabled={busy}
                      onChange={(e) =>
                        void onAddMember(m.nodeId, m.displayName, e.target.value, m.teams, m.branchScopes)
                      }
                    >
                      <option value="Owner">Owner</option>
                      <option value="Lead">Lead</option>
                      <option value="Writer">Writer</option>
                      <option value="Reader">Reader</option>
                    </select>
                    {m.nodeId !== policy.myNodeId && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={busy}
                        onClick={() => void onRemoveMember(m.nodeId)}
                      >
                        Remove
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      )}

      {tab === "teams" && (
        <section className="card">
          <div>
            <h2 className="card-title">Teams</h2>
            <p className="card-subtitle">Group members under a lead with shared branch patterns</p>
          </div>

          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!teamName.trim() || !teamLead.trim() || busy) return;
              await onCreateTeam(
                teamName.trim(),
                teamLead.trim(),
                teamBranches.split(",").map((s) => s.trim()).filter(Boolean)
              );
              setTeamName("");
              setTeamLead("");
            }}
            style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}
          >
            <input
              className="input"
              placeholder="Team name (e.g. backend)"
              value={teamName}
              onChange={(e) => setTeamName(e.target.value)}
              required
            />
            <input
              className="input mono"
              placeholder="Lead Device ID"
              value={teamLead}
              onChange={(e) => setTeamLead(e.target.value)}
              required
            />
            <input
              className="input mono"
              placeholder="Allowed branches (e.g. team/*)"
              value={teamBranches}
              onChange={(e) => setTeamBranches(e.target.value)}
            />
            <button
              type="submit"
              className="btn btn-primary"
              disabled={busy || !teamName.trim() || !teamLead.trim()}
            >
              Create Team
            </button>
          </form>

          <div className="list-stack" style={{ maxHeight: 360, overflowY: "auto" }}>
            {(policy?.teams ?? []).length === 0 ? (
              <div className="empty-state">
                No teams configured yet. Create a team above to scope branch access by group.
              </div>
            ) : (
              (policy?.teams ?? []).map((t) => (
                <div key={t.name} className="list-row">
                  <div>
                    <span style={{ fontWeight: 600, fontSize: 13 }}>{t.name}</span>
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginLeft: 8 }}>
                      lead:{t.leadNodeId.slice(0, 10)}… · {t.memberNodeIds.length} member(s)
                    </span>
                  </div>
                  <div style={{ display: "flex", gap: 4 }}>
                    {t.allowedBranchPatterns.map((p) => (
                      <span key={p} className="pill mono" style={{ fontSize: 10 }}>{p}</span>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      )}

      {tab === "rules" && (
        <section className="card">
          <div>
            <h2 className="card-title">Branch rules</h2>
            <p className="card-subtitle">Require specific roles and approval counts before merging or pushing</p>
          </div>

          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!rulePattern.trim() || busy) return;
              await onProtectBranch(
                rulePattern.trim(),
                ruleRole,
                ruleMinApprovals,
                ruleTeams.split(",").map((s) => s.trim()).filter(Boolean)
              );
            }}
            style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}
          >
            <input
              className="input mono"
              placeholder="Branch pattern (e.g. main)"
              value={rulePattern}
              onChange={(e) => setRulePattern(e.target.value)}
              required
            />
            <select
              className="branch-select"
              value={ruleRole}
              onChange={(e) => setRuleRole(e.target.value)}
            >
              <option value="Owner">Owner</option>
              <option value="Lead">Lead</option>
              <option value="Writer">Writer</option>
            </select>
            <input
              className="input"
              type="number"
              min={1}
              max={10}
              value={ruleMinApprovals}
              onChange={(e) => setRuleMinApprovals(Number(e.target.value) || 1)}
              title="Minimum approvals"
            />
            <input
              className="input"
              placeholder="Allowed teams (optional)"
              value={ruleTeams}
              onChange={(e) => setRuleTeams(e.target.value)}
            />
            <button
              type="submit"
              className="btn btn-primary"
              style={{ gridColumn: "1 / -1" }}
              disabled={busy || !rulePattern.trim()}
            >
              Protect Branch Pattern
            </button>
          </form>

          <div className="list-stack" style={{ maxHeight: 360, overflowY: "auto" }}>
            {(policy?.branchRules ?? []).length === 0 ? (
              <div className="empty-state">
                No branch protection rules configured yet. Protect <span className="mono">main</span> above to enforce reviews.
              </div>
            ) : (
              (policy?.branchRules ?? []).map((r) => (
                <div key={r.pattern} className="list-row">
                  <span className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>
                    {r.pattern}
                  </span>
                  <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    requires {r.minApprovals} {r.requiredApproverRoles.join("/")} approval(s)
                  </span>
                </div>
              ))
            )}
          </div>
        </section>
      )}

      {tab === "approvals" && (
        <section className="card">
          <div>
            <h2 className="card-title">Approvals</h2>
            <p className="card-subtitle">Signed collaborator approvals &amp; branch merge checks</p>
          </div>

          <form onSubmit={submitCr} style={{ display: "flex", gap: 8 }}>
            <input
              className="input"
              placeholder="Change request title..."
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
            <select
              className="branch-select mono"
              style={{ maxWidth: 130 }}
              value={branch}
              onChange={(e) => setBranch(e.target.value)}
            >
              {branches.map((b) => (
                <option key={b.refIdHex} value={b.name}>
                  {b.name}
                </option>
              ))}
            </select>
            <button type="submit" className="btn btn-primary" disabled={busy || !title.trim()}>
              Create CR
            </button>
          </form>

          <div className="list-stack">
            {crs.length === 0 ? (
              <div className="empty-state">
                No change requests yet. Enter a title above to start a signed approval flow.
              </div>
            ) : (
              crs.map((cr) => {
                const pct = Math.min(
                  100,
                  Math.round((cr.approvalsCount / Math.max(1, cr.requiredApprovals)) * 100)
                );
                return (
                  <div
                    key={cr.id}
                    className="list-row"
                    style={{ flexDirection: "column", alignItems: "stretch", gap: 10 }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <div>
                        <span className="mono" style={{ color: "var(--text-muted)", marginRight: 8 }}>
                          {cr.id}
                        </span>
                        <span style={{ fontWeight: 600 }}>{cr.title}</span>
                      </div>
                      <span className={`pill ${cr.readyToMerge ? "pill-emerald" : "pill-amber"} mono`}>
                        {cr.approvalsCount}/{cr.requiredApprovals} approvals
                      </span>
                    </div>
                    <div className="progress-track">
                      <div
                        className="progress-fill"
                        style={{
                          width: `${pct}%`,
                          background: cr.readyToMerge ? "var(--emerald-text)" : "var(--accent)",
                        }}
                      />
                    </div>
                    <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                      <button
                        type="button"
                        className="btn btn-secondary"
                        disabled={busy}
                        onClick={() => onApproveCr(cr.id)}
                      >
                        Sign Approval
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={busy}
                        onClick={() => onMergeCheckCr(cr.id)}
                      >
                        Verify Merge Readiness
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </section>
      )}

      {tab === "activity" && (
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Activity</h2>
              <p className="card-subtitle">Tamper-evident hash-chained security log</p>
            </div>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={onVerifyAudit}>
              Verify Chain
            </button>
          </div>

          {audit && (
            <div className="list-row">
              <span style={{ fontSize: 12 }}>
                {audit.recordCount} signed audit record(s) verified
              </span>
              <span className={`pill ${audit.verified ? "pill-emerald" : "pill-rose"}`}>
                {audit.verified ? "Chain Intact" : "Chain Broken"}
              </span>
            </div>
          )}

          <div className="list-stack" style={{ maxHeight: 420, overflowY: "auto" }}>
            {!audit || audit.records.length === 0 ? (
              <div className="empty-state">
                No audit records loaded yet. Click <strong>Verify Chain</strong> above to inspect and verify the log.
              </div>
            ) : (
              audit.records.map((r) => (
                <div key={r.seq} className="list-row">
                  <div>
                    <div style={{ fontWeight: 500 }}>
                      <span className="mono" style={{ color: "var(--text-muted)", marginRight: 8 }}>
                        #{r.seq}
                      </span>
                      {r.eventKind}
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      actor:{r.actorShort} · target:{r.targetShort} · prev:{r.prevHashShort}
                    </div>
                  </div>
                  <span className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                    {new Date(r.timestampMs).toLocaleTimeString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </section>
      )}
    </div>
  );
}
