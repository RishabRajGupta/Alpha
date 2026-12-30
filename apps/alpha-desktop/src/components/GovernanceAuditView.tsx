import { useEffect, useMemo, useState } from "react";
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

function roleBadgeClass(role: string): string {
  if (role === "Owner") return "pill-emerald";
  if (role === "Lead") return "pill-amber";
  return "";
}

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
  const [selectedMemberId, setSelectedMemberId] = useState<string | null>(null);
  const [selectedTeamName, setSelectedTeamName] = useState<string | null>(null);
  const [selectedRulePattern, setSelectedRulePattern] = useState<string | null>(null);
  const [selectedCrId, setSelectedCrId] = useState<string | null>(null);

  const [inviteOpen, setInviteOpen] = useState(false);
  const [teamSheetOpen, setTeamSheetOpen] = useState(false);
  const [ruleSheetOpen, setRuleSheetOpen] = useState(false);
  const [crSheetOpen, setCrSheetOpen] = useState(false);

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

  useEffect(() => {
    if (policy && policy.members.length > 0 && !selectedMemberId) {
      setSelectedMemberId(policy.members[0].nodeId);
    }
  }, [policy, selectedMemberId]);

  const selectedMember = useMemo(
    () => policy?.members.find((m) => m.nodeId === selectedMemberId) ?? null,
    [policy, selectedMemberId]
  );

  const selectedTeam = useMemo(
    () => policy?.teams.find((t) => t.name === selectedTeamName) ?? policy?.teams[0] ?? null,
    [policy, selectedTeamName]
  );

  const selectedRule = useMemo(
    () =>
      policy?.branchRules.find((r) => r.pattern === selectedRulePattern) ??
      policy?.branchRules[0] ??
      null,
    [policy, selectedRulePattern]
  );

  const selectedCr = useMemo(
    () => crs.find((c) => c.id === selectedCrId) ?? crs[0] ?? null,
    [crs, selectedCrId]
  );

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
            <span className="pill pill-emerald mono" style={{ fontSize: 11.5 }}>
              Policy v{policy.version} · {policy.myRole}
            </span>
          )}
          {tab === "members" && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setInviteOpen(true)}
            >
              Invite
            </button>
          )}
          {tab === "teams" && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setTeamSheetOpen(true)}
            >
              New Team
            </button>
          )}
          {tab === "rules" && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setRuleSheetOpen(true)}
            >
              Add Rule
            </button>
          )}
          {tab === "approvals" && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setCrSheetOpen(true)}
            >
              New Request
            </button>
          )}
          {tab === "activity" && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy}
              onClick={onVerifyAudit}
            >
              Verify Chain
            </button>
          )}
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={busy}
            onClick={onRefreshPolicy}
          >
            Refresh
          </button>
        </div>
      </div>

      {/* MEMBERS */}
      {tab === "members" && (
        <div className="grid-2" style={{ alignItems: "start" }}>
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Members</h2>
                <p className="card-subtitle">
                  People with signed access to read, write, or approve snapshots
                </p>
              </div>
              <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                {policy?.members.length ?? 0} total
              </span>
            </div>

            <div className="list-stack" style={{ maxHeight: 420, overflowY: "auto" }}>
              {!policy ? (
                <div className="empty-state">Loading repository members…</div>
              ) : policy.members.length === 0 ? (
                <div className="empty-state">
                  No collaborators yet. Click <strong>Invite</strong> above to add someone by Device ID.
                </div>
              ) : (
                policy.members.map((m) => {
                  const active = selectedMember?.nodeId === m.nodeId;
                  return (
                    <button
                      key={m.nodeId}
                      type="button"
                      className="list-row"
                      onClick={() => setSelectedMemberId(m.nodeId)}
                      style={{
                        width: "100%",
                        textAlign: "left",
                        borderColor: active ? "var(--ring-active)" : undefined,
                        background: active ? "rgba(99, 102, 241, 0.08)" : undefined,
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: 1 }}>
                        <div
                          style={{
                            width: 32,
                            height: 32,
                            borderRadius: "50%",
                            background: "var(--accent-bg)",
                            border: "1px solid rgba(99, 102, 241, 0.35)",
                            color: "#a5b4fc",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "center",
                            fontSize: 12.5,
                            fontWeight: 600,
                            flexShrink: 0,
                          }}
                        >
                          {(m.displayName || m.nodeId || "M").slice(0, 1).toUpperCase()}
                        </div>
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            <span style={{ fontWeight: 600, fontSize: 13 }}>
                              {m.displayName || "Collaborator"}
                            </span>
                            <span className={`pill ${roleBadgeClass(m.role)}`} style={{ fontSize: 11 }}>
                              {m.role}
                            </span>
                          </div>
                          <div className="mono truncate" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                            {m.branchScopes.length > 0 ? m.branchScopes.join(", ") : "All branches"}
                          </div>
                        </div>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </section>

          <section className="card">
            {!selectedMember ? (
              <div className="empty-state">
                Select a member on the left to inspect their role, Device ID, and branch access.
              </div>
            ) : (
              <>
                <div className="card-header">
                  <div>
                    <h2 className="card-title">{selectedMember.displayName || "Collaborator"}</h2>
                    <p className="card-subtitle mono" style={{ marginTop: 4, wordBreak: "break-all" }}>
                      {selectedMember.nodeId}
                    </p>
                  </div>
                  <span className={`pill ${roleBadgeClass(selectedMember.role)}`}>
                    {selectedMember.role}
                  </span>
                </div>

                <div className="field">
                  <span className="field-label">Role</span>
                  <select
                    className="branch-select"
                    value={selectedMember.role}
                    disabled={busy}
                    onChange={(e) =>
                      void onAddMember(
                        selectedMember.nodeId,
                        selectedMember.displayName,
                        e.target.value,
                        selectedMember.teams,
                        selectedMember.branchScopes
                      )
                    }
                  >
                    <option value="Owner">Owner (Full control &amp; sequencing)</option>
                    <option value="Lead">Lead (Manage teams &amp; approve merges)</option>
                    <option value="Writer">Writer (Commit to allowed branches)</option>
                    <option value="Reader">Reader (Read-only, local edits only)</option>
                  </select>
                </div>

                <div className="list-row">
                  <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>Branch access</span>
                  <span className="mono" style={{ fontSize: 12.5 }}>
                    {selectedMember.branchScopes.length > 0
                      ? selectedMember.branchScopes.join(", ")
                      : "Default for role"}
                  </span>
                </div>

                <div className="list-row">
                  <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>Teams</span>
                  <span className="mono" style={{ fontSize: 12.5 }}>
                    {selectedMember.teams.length > 0 ? selectedMember.teams.join(", ") : "None"}
                  </span>
                </div>

                {selectedMember.nodeId !== policy?.myNodeId && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ color: "var(--rose-text)", alignSelf: "flex-start" }}
                    disabled={busy}
                    onClick={() => void onRemoveMember(selectedMember.nodeId)}
                  >
                    Remove Member
                  </button>
                )}
              </>
            )}
          </section>
        </div>
      )}

      {/* TEAMS */}
      {tab === "teams" && (
        <div className="grid-2" style={{ alignItems: "start" }}>
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Teams</h2>
                <p className="card-subtitle">Named groups with shared branch permissions</p>
              </div>
            </div>
            <div className="list-stack" style={{ maxHeight: 400, overflowY: "auto" }}>
              {(policy?.teams ?? []).length === 0 ? (
                <div className="empty-state">
                  No teams yet. Click <strong>New Team</strong> above to group collaborators by branch scope.
                </div>
              ) : (
                (policy?.teams ?? []).map((t) => (
                  <button
                    key={t.name}
                    type="button"
                    className="list-row"
                    onClick={() => setSelectedTeamName(t.name)}
                    style={{
                      width: "100%",
                      textAlign: "left",
                      borderColor: selectedTeam?.name === t.name ? "var(--ring-active)" : undefined,
                    }}
                  >
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>{t.name}</div>
                      <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                        {t.memberNodeIds.length} member(s)
                      </div>
                    </div>
                    <span className="pill mono" style={{ fontSize: 11 }}>
                      {t.allowedBranchPatterns.join(", ") || "All"}
                    </span>
                  </button>
                ))
              )}
            </div>
          </section>
          <section className="card">
            {!selectedTeam ? (
              <div className="empty-state">
                Select a team to inspect its lead, members, and allowed branch patterns.
              </div>
            ) : (
              <>
                <h2 className="card-title">{selectedTeam.name}</h2>
                <div className="list-row">
                  <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>Lead Device ID</span>
                  <span className="mono" style={{ fontSize: 12 }}>{selectedTeam.leadNodeId.slice(0, 18)}…</span>
                </div>
                <div className="list-row">
                  <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>Allowed branches</span>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {selectedTeam.allowedBranchPatterns.join(", ") || "None"}
                  </span>
                </div>
              </>
            )}
          </section>
        </div>
      )}

      {/* BRANCH RULES */}
      {tab === "rules" && (
        <div className="grid-2" style={{ alignItems: "start" }}>
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Branch rules</h2>
                <p className="card-subtitle">Required roles and approval counts per branch pattern</p>
              </div>
            </div>
            <div className="list-stack" style={{ maxHeight: 400, overflowY: "auto" }}>
              {(policy?.branchRules ?? []).length === 0 ? (
                <div className="empty-state">
                  No branch rules configured. Click <strong>Add Rule</strong> to protect <span className="mono">main</span>.
                </div>
              ) : (
                (policy?.branchRules ?? []).map((r) => (
                  <button
                    key={r.pattern}
                    type="button"
                    className="list-row"
                    onClick={() => setSelectedRulePattern(r.pattern)}
                    style={{
                      width: "100%",
                      textAlign: "left",
                      borderColor: selectedRule?.pattern === r.pattern ? "var(--ring-active)" : undefined,
                    }}
                  >
                    <span className="mono" style={{ fontSize: 13, fontWeight: 600 }}>{r.pattern}</span>
                    <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      {r.minApprovals} approval(s)
                    </span>
                  </button>
                ))
              )}
            </div>
          </section>
          <section className="card">
            {!selectedRule ? (
              <div className="empty-state">
                Select a branch rule to inspect required push roles and approvers.
              </div>
            ) : (
              <>
                <h2 className="card-title mono">{selectedRule.pattern}</h2>
                <div className="list-row">
                  <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>Minimum approvals</span>
                  <span className="mono" style={{ fontSize: 13 }}>{selectedRule.minApprovals}</span>
                </div>
                <div className="list-row">
                  <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>Approver roles</span>
                  <span className="mono" style={{ fontSize: 12.5 }}>
                    {selectedRule.requiredApproverRoles.join(", ")}
                  </span>
                </div>
              </>
            )}
          </section>
        </div>
      )}

      {/* APPROVALS */}
      {tab === "approvals" && (
        <div className="grid-2" style={{ alignItems: "start" }}>
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Approvals</h2>
                <p className="card-subtitle">Signed collaborator approvals &amp; merge readiness</p>
              </div>
            </div>
            <div className="list-stack" style={{ maxHeight: 400, overflowY: "auto" }}>
              {crs.length === 0 ? (
                <div className="empty-state">
                  No change requests yet. Click <strong>New Request</strong> above to start a signed approval flow.
                </div>
              ) : (
                crs.map((cr) => (
                  <button
                    key={cr.id}
                    type="button"
                    className="list-row"
                    onClick={() => setSelectedCrId(cr.id)}
                    style={{
                      width: "100%",
                      textAlign: "left",
                      borderColor: selectedCr?.id === cr.id ? "var(--ring-active)" : undefined,
                    }}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>{cr.title}</div>
                      <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>{cr.id}</div>
                    </div>
                    <span className={`pill ${cr.readyToMerge ? "pill-emerald" : "pill-amber"} mono`}>
                      {cr.approvalsCount}/{cr.requiredApprovals}
                    </span>
                  </button>
                ))
              )}
            </div>
          </section>
          <section className="card">
            {!selectedCr ? (
              <div className="empty-state">
                Select a change request to sign an approval or verify merge readiness.
              </div>
            ) : (
              <>
                <div className="card-header">
                  <div>
                    <h2 className="card-title">{selectedCr.title}</h2>
                    <p className="card-subtitle mono">{selectedCr.id}</p>
                  </div>
                  <span className={`pill ${selectedCr.readyToMerge ? "pill-emerald" : "pill-amber"} mono`}>
                    {selectedCr.approvalsCount}/{selectedCr.requiredApprovals} approvals
                  </span>
                </div>
                <div className="progress-track">
                  <div
                    className="progress-fill"
                    style={{
                      width: `${Math.min(100, Math.round((selectedCr.approvalsCount / Math.max(1, selectedCr.requiredApprovals)) * 100))}%`,
                      background: selectedCr.readyToMerge ? "var(--emerald-text)" : "var(--accent)",
                    }}
                  />
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    disabled={busy}
                    onClick={() => onApproveCr(selectedCr.id)}
                  >
                    Sign Approval
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy}
                    onClick={() => onMergeCheckCr(selectedCr.id)}
                  >
                    Verify Merge Readiness
                  </button>
                </div>
              </>
            )}
          </section>
        </div>
      )}

      {/* ACTIVITY */}
      {tab === "activity" && (
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Activity</h2>
              <p className="card-subtitle">Tamper-evident hash-chained security log</p>
            </div>
            {audit && (
              <span className={`pill ${audit.verified ? "pill-emerald" : "pill-rose"}`}>
                {audit.verified ? `Chain Intact (${audit.recordCount})` : "Chain Broken"}
              </span>
            )}
          </div>
          <div className="list-stack" style={{ maxHeight: 420, overflowY: "auto" }}>
            {!audit || audit.records.length === 0 ? (
              <div className="empty-state">
                No audit records loaded yet. Click <strong>Verify Chain</strong> above to inspect and verify the log.
              </div>
            ) : (
              audit.records.map((r) => (
                <div key={r.seq} className="list-row">
                  <div>
                    <div style={{ fontWeight: 500, fontSize: 13 }}>
                      <span className="mono" style={{ color: "var(--text-muted)", marginRight: 8 }}>#{r.seq}</span>
                      {r.eventKind}
                    </div>
                    <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      actor:{r.actorShort} · target:{r.targetShort} · prev:{r.prevHashShort}
                    </div>
                  </div>
                  <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    {new Date(r.timestampMs).toLocaleTimeString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </section>
      )}

      {/* INVITE SHEET */}
      {inviteOpen && (
        <div className="modal-backdrop" style={{ paddingTop: 0, alignItems: "center" }} onClick={() => setInviteOpen(false)}>
          <form
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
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
              setInviteOpen(false);
            }}
            style={{
              width: "min(460px, 92vw)",
              background: "#121318",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <h3 className="card-title">Invite Collaborator</h3>
            <input
              autoFocus
              className="input mono"
              placeholder="Person's Device ID (alpha-id:... or hex)"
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
            <select className="branch-select" value={memberRole} onChange={(e) => setMemberRole(e.target.value)}>
              <option value="Owner">Owner</option>
              <option value="Lead">Lead</option>
              <option value="Writer">Writer</option>
              <option value="Reader">Reader</option>
            </select>
            <input
              className="input"
              placeholder="Team (optional)"
              value={memberTeam}
              onChange={(e) => setMemberTeam(e.target.value)}
            />
            <input
              className="input mono"
              placeholder="Branch scopes (optional, e.g. main, team/*)"
              value={memberBranches}
              onChange={(e) => setMemberBranches(e.target.value)}
            />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setInviteOpen(false)}>Cancel</button>
              <button type="submit" className="btn btn-primary" disabled={busy || !memberNodeId.trim()}>
                Send Invite / Save Role
              </button>
            </div>
          </form>
        </div>
      )}

      {/* TEAM SHEET */}
      {teamSheetOpen && (
        <div className="modal-backdrop" style={{ paddingTop: 0, alignItems: "center" }} onClick={() => setTeamSheetOpen(false)}>
          <form
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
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
              setTeamSheetOpen(false);
            }}
            style={{
              width: "min(440px, 92vw)",
              background: "#121318",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <h3 className="card-title">New Team</h3>
            <input autoFocus className="input" placeholder="Team name" value={teamName} onChange={(e) => setTeamName(e.target.value)} required />
            <input className="input mono" placeholder="Lead Device ID" value={teamLead} onChange={(e) => setTeamLead(e.target.value)} required />
            <input className="input mono" placeholder="Allowed branches (team/*)" value={teamBranches} onChange={(e) => setTeamBranches(e.target.value)} />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setTeamSheetOpen(false)}>Cancel</button>
              <button type="submit" className="btn btn-primary" disabled={busy || !teamName.trim() || !teamLead.trim()}>Create Team</button>
            </div>
          </form>
        </div>
      )}

      {/* RULE SHEET */}
      {ruleSheetOpen && (
        <div className="modal-backdrop" style={{ paddingTop: 0, alignItems: "center" }} onClick={() => setRuleSheetOpen(false)}>
          <form
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
            onSubmit={async (e) => {
              e.preventDefault();
              if (!rulePattern.trim() || busy) return;
              await onProtectBranch(
                rulePattern.trim(),
                ruleRole,
                ruleMinApprovals,
                ruleTeams.split(",").map((s) => s.trim()).filter(Boolean)
              );
              setRuleSheetOpen(false);
            }}
            style={{
              width: "min(440px, 92vw)",
              background: "#121318",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <h3 className="card-title">Add Branch Rule</h3>
            <input autoFocus className="input mono" placeholder="Branch pattern (e.g. main)" value={rulePattern} onChange={(e) => setRulePattern(e.target.value)} required />
            <select className="branch-select" value={ruleRole} onChange={(e) => setRuleRole(e.target.value)}>
              <option value="Owner">Owner</option>
              <option value="Lead">Lead</option>
              <option value="Writer">Writer</option>
            </select>
            <input className="input" type="number" min={1} max={10} value={ruleMinApprovals} onChange={(e) => setRuleMinApprovals(Number(e.target.value) || 1)} />
            <input className="input" placeholder="Allowed teams (optional)" value={ruleTeams} onChange={(e) => setRuleTeams(e.target.value)} />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setRuleSheetOpen(false)}>Cancel</button>
              <button type="submit" className="btn btn-primary" disabled={busy || !rulePattern.trim()}>Protect Branch</button>
            </div>
          </form>
        </div>
      )}

      {/* CR SHEET */}
      {crSheetOpen && (
        <div className="modal-backdrop" style={{ paddingTop: 0, alignItems: "center" }} onClick={() => setCrSheetOpen(false)}>
          <form
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
            onSubmit={async (e) => {
              e.preventDefault();
              if (!title.trim() || busy) return;
              await onCreateCr(title.trim(), branch);
              setTitle("");
              setCrSheetOpen(false);
            }}
            style={{
              width: "min(440px, 92vw)",
              background: "#121318",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <h3 className="card-title">New Change Request</h3>
            <input autoFocus className="input" placeholder="Change request title…" value={title} onChange={(e) => setTitle(e.target.value)} required />
            <select className="branch-select mono" value={branch} onChange={(e) => setBranch(e.target.value)}>
              {branches.map((b) => (
                <option key={b.refIdHex} value={b.name}>{b.name}</option>
              ))}
            </select>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setCrSheetOpen(false)}>Cancel</button>
              <button type="submit" className="btn btn-primary" disabled={busy || !title.trim()}>Create Request</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
