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
  onLeaveRepo?: (removeFromProject: boolean, deleteVault: boolean) => Promise<void>;
  onCopy: (text: string, label: string) => void;
}

function formatBranchScopes(scopes: string[]): string {
  if (scopes.length === 0) return "All branches";
  const mapped = scopes.map((s) => (s.trim() === "*" ? "All branches" : s.trim())).filter(Boolean);
  return mapped.length > 0 ? mapped.join(", ") : "All branches";
}

function shortMiddleId(id: string): string {
  if (id.length <= 22) return id;
  return `${id.slice(0, 10)}…${id.slice(-8)}`;
}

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
  onLeaveRepo,
  onCopy,
}: Props) {
  const [selectedMemberId, setSelectedMemberId] = useState<string | null>(null);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [teamSheetOpen, setTeamSheetOpen] = useState(false);
  const [ruleSheetOpen, setRuleSheetOpen] = useState(false);
  const [crSheetOpen, setCrSheetOpen] = useState(false);
  const [leaveModalOpen, setLeaveModalOpen] = useState(false);
  const [leaveDeleteVault, setLeaveDeleteVault] = useState(false);

  useEffect(() => {
    if (!leaveModalOpen && !inviteOpen && !teamSheetOpen && !ruleSheetOpen && !crSheetOpen) {
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        if (leaveModalOpen) setLeaveModalOpen(false);
        else if (crSheetOpen) setCrSheetOpen(false);
        else if (ruleSheetOpen) setRuleSheetOpen(false);
        else if (teamSheetOpen) setTeamSheetOpen(false);
        else if (inviteOpen) setInviteOpen(false);
      } else if (e.key === "Enter" && leaveModalOpen && onLeaveRepo && !busy && !e.shiftKey) {
        const active = document.activeElement as HTMLElement | null;
        if (active?.tagName === "BUTTON" && /\bcancel\b/i.test(active.textContent ?? "")) {
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        const del = leaveDeleteVault;
        setLeaveModalOpen(false);
        void onLeaveRepo(true, del);
      }
    };
    window.addEventListener("keydown", onKey, { capture: true });
    return () => window.removeEventListener("keydown", onKey, { capture: true });
  }, [
    leaveModalOpen,
    leaveDeleteVault,
    inviteOpen,
    teamSheetOpen,
    ruleSheetOpen,
    crSheetOpen,
    onLeaveRepo,
    busy,
  ]);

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

  // Load Activity automatically on mount
  useEffect(() => {
    if (!audit) {
      void onVerifyAudit();
    }
  }, [audit, onVerifyAudit]);

  useEffect(() => {
    if (policy && policy.members.length > 0 && !selectedMemberId) {
      setSelectedMemberId(policy.members[0].nodeId);
    }
  }, [policy, selectedMemberId]);

  const ownerCount = useMemo(
    () => (policy?.members ?? []).filter((m) => m.role === "Owner").length,
    [policy]
  );

  const selectedMember = useMemo(
    () => policy?.members.find((m) => m.nodeId === selectedMemberId) ?? policy?.members[0] ?? null,
    [policy, selectedMemberId]
  );

  const isSelectedLastOwner =
    selectedMember?.role === "Owner" && ownerCount <= 1;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 24, width: "100%" }}>
      {/* Single header row */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
          paddingBottom: 12,
          borderBottom: "1px solid var(--border-hairline)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
          <h1 className="card-title" style={{ margin: 0, fontSize: 16 }}>
            Team &amp; Permissions
          </h1>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setInviteOpen(true)}
          >
            Invite
          </button>
        </div>
      </div>

      {/* 1. Members (on top) */}
      <section className="card" style={{ width: "100%" }}>
        <div className="card-header">
          <div>
            <h2 className="card-title">Members</h2>
            <p className="card-subtitle">
              Signed repository members, roles, and branch access
            </p>
          </div>
          <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
            {policy?.members.length ?? 0} member{(policy?.members.length ?? 0) === 1 ? "" : "s"}
          </span>
        </div>

        <div className="grid-2" style={{ alignItems: "start" }}>
          <div className="list-stack" style={{ maxHeight: 340, overflowY: "auto" }}>
            {!policy ? (
              <div className="empty-state">Loading repository members…</div>
            ) : policy.members.length === 0 ? (
              <div className="empty-state">
                No members yet. Click <strong>Invite</strong> above to add a collaborator by Device ID.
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
                      background: active ? "var(--bg-hover)" : undefined,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: 1 }}>
                      <div
                        style={{
                          width: 30,
                          height: 30,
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
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <span className="truncate" style={{ fontWeight: 600, fontSize: 13 }}>
                            {m.displayName || "Collaborator"}
                          </span>
                          {(m.displayName ?? "").trim().toLowerCase() !== m.role.toLowerCase() && (
                            <span className={`pill ${roleBadgeClass(m.role)}`} style={{ fontSize: 11 }}>
                              {m.role}
                            </span>
                          )}
                        </div>
                        <div className="mono truncate" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                          {formatBranchScopes(m.branchScopes)}
                        </div>
                      </div>
                    </div>
                  </button>
                );
              })
            )}
          </div>

          <div
            style={{
              padding: 14,
              borderRadius: "var(--radius-md)",
              border: "1px solid var(--border-hairline)",
              background: "var(--bg-chrome-solid)",
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            {!selectedMember ? (
              <div className="empty-state">
                Select a member to inspect their Device ID, role, branch access, and teams.
              </div>
            ) : (
              <>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <span style={{ fontWeight: 600, fontSize: 14 }}>
                    {selectedMember.displayName || "Collaborator"}
                  </span>
                  <span className={`pill ${roleBadgeClass(selectedMember.role)}`}>
                    {selectedMember.role}
                  </span>
                </div>

                <div className="field">
                  <span className="field-label">Device ID</span>
                  <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <span className="input mono truncate" style={{ flex: 1, display: "flex", alignItems: "center" }} title={selectedMember.nodeId}>
                      {shortMiddleId(selectedMember.nodeId)}
                    </span>
                    <button
                      type="button"
                      className="btn btn-secondary shrink-0"
                      onClick={() => onCopy(selectedMember.nodeId, "Member Device ID")}
                    >
                      Copy
                    </button>
                  </div>
                </div>

                <div className="field">
                  <span className="field-label">Role</span>
                  <select
                    className="branch-select"
                    style={{ width: "100%" }}
                    value={selectedMember.role}
                    disabled={busy || isSelectedLastOwner}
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
                      ? formatBranchScopes(selectedMember.branchScopes)
                      : "All branches (default)"}
                  </span>
                </div>

                <div className="list-row">
                  <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>Teams</span>
                  <span className="mono" style={{ fontSize: 12.5 }}>
                    {selectedMember.teams.length > 0 ? selectedMember.teams.join(", ") : "None"}
                  </span>
                </div>

                {isSelectedLastOwner && (
                  <div style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.45 }}>
                    This is the last Owner. Promote another member to Owner before demoting or removing them from policy.
                  </div>
                )}

                <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                  {!isSelectedLastOwner &&
                    !(policy?.myNodeId && selectedMember.nodeId === policy.myNodeId) && (
                      <button
                        type="button"
                        className="btn btn-secondary"
                        style={{ color: "var(--rose-text)" }}
                        disabled={busy}
                        onClick={() => void onRemoveMember(selectedMember.nodeId)}
                      >
                        Remove Member
                      </button>
                    )}
                  {onLeaveRepo && policy?.myNodeId && selectedMember.nodeId === policy.myNodeId && (
                    <button
                      type="button"
                      className="btn btn-secondary"
                      style={{ color: "var(--rose-text)" }}
                      disabled={busy}
                      onClick={() => {
                        setLeaveDeleteVault(false);
                        setLeaveModalOpen(true);
                      }}
                    >
                      Remove Myself &amp; Delete from Project…
                    </button>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      </section>

      {/* 2. Teams beside Branch rules */}
      <div className="grid-2" style={{ alignItems: "start" }}>
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Teams</h2>
              <p className="card-subtitle">Groups with shared branch access</p>
            </div>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setTeamSheetOpen(true)}>
              New Team
            </button>
          </div>
          <div className="list-stack" style={{ maxHeight: 280, overflowY: "auto" }}>
            {(policy?.teams ?? []).length === 0 ? (
              <div className="empty-state">
                No teams configured. Create a team to grant a group shared branch patterns.
              </div>
            ) : (
              (policy?.teams ?? []).map((t) => (
                <div key={t.name} className="list-row">
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 600, fontSize: 13 }}>{t.name}</div>
                    <div className="mono truncate" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      {t.memberNodeIds.length} member(s) · lead {t.leadNodeId.slice(0, 12)}…
                    </div>
                  </div>
                  <span className="pill mono shrink-0" style={{ fontSize: 11.5 }}>
                    {formatBranchScopes(t.allowedBranchPatterns)}
                  </span>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Branch rules</h2>
              <p className="card-subtitle">Required roles and approvals per branch</p>
            </div>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setRuleSheetOpen(true)}>
              Add Rule
            </button>
          </div>
          <div className="list-stack" style={{ maxHeight: 280, overflowY: "auto" }}>
            {(policy?.branchRules ?? []).length === 0 ? (
              <div className="empty-state">
                No branch rules configured. Add a rule for <span className="mono">main</span> to require approvals.
              </div>
            ) : (
              (policy?.branchRules ?? []).map((r) => (
                <div key={r.pattern} className="list-row">
                  <span className="mono" style={{ fontSize: 13, fontWeight: 600 }}>
                    {r.pattern.trim() === "*" ? "All branches" : r.pattern}
                  </span>
                  <span style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                    {r.minApprovals} {r.requiredApproverRoles.join("/")} approval(s)
                  </span>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* 3. Approvals beside Activity */}
      <div className="grid-2" style={{ alignItems: "start" }}>
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Approvals</h2>
              <p className="card-subtitle">Signed change requests and merge checks</p>
            </div>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setCrSheetOpen(true)}>
              New Request
            </button>
          </div>
          <div className="list-stack" style={{ maxHeight: 320, overflowY: "auto" }}>
            {crs.length === 0 ? (
              <div className="empty-state">
                No change requests yet. Create one to collect signed approvals before merging.
              </div>
            ) : (
              crs.map((cr) => (
                <div key={cr.id} className="list-row" style={{ flexDirection: "column", alignItems: "stretch", gap: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                    <span style={{ fontWeight: 600, fontSize: 13 }}>{cr.title}</span>
                    <span className={`pill ${cr.readyToMerge ? "pill-emerald" : "pill-amber"} mono`}>
                      {cr.approvalsCount}/{cr.requiredApprovals}
                    </span>
                  </div>
                  <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                    <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={() => onApproveCr(cr.id)}>
                      Sign Approval
                    </button>
                    <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => onMergeCheckCr(cr.id)}>
                      Verify Merge
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Activity</h2>
              <p className="card-subtitle">Hash-chained security log</p>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              {audit && (
                <span className={`pill ${audit.verified ? "pill-emerald" : "pill-rose"}`}>
                  {audit.verified ? `Intact (${audit.recordCount})` : "Broken"}
                </span>
              )}
              <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={onVerifyAudit}>
                Verify chain
              </button>
            </div>
          </div>
          <div className="list-stack" style={{ maxHeight: 320, overflowY: "auto" }}>
            {!audit || audit.records.length === 0 ? (
              <div className="empty-state">
                No audit records yet. Commits and policy changes appear here automatically.
              </div>
            ) : (
              audit.records.map((r) => (
                <div key={r.seq} className="list-row">
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 500, fontSize: 13 }}>
                      <span className="mono" style={{ color: "var(--text-muted)", marginRight: 8 }}>#{r.seq}</span>
                      {r.eventKind}
                    </div>
                    <div className="mono truncate" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      actor:{r.actorShort} · target:{r.targetShort}
                    </div>
                  </div>
                  <span className="mono shrink-0" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    {new Date(r.timestampMs).toLocaleTimeString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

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
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <h3 className="card-title">Invite Collaborator</h3>
            <input autoFocus className="input mono" autoCorrect="off" autoCapitalize="off" autoComplete="off" spellCheck={false} placeholder="Person's Device ID (alpha-id:... or hex)" value={memberNodeId} onChange={(e) => setMemberNodeId(e.target.value)} required />
            <input className="input" autoCorrect="off" autoCapitalize="off" autoComplete="off" spellCheck={false} placeholder="Display name" value={memberName} onChange={(e) => setMemberName(e.target.value)} />
            <select className="branch-select" value={memberRole} onChange={(e) => setMemberRole(e.target.value)}>
              <option value="Owner">Owner</option>
              <option value="Lead">Lead</option>
              <option value="Writer">Writer</option>
              <option value="Reader">Reader</option>
            </select>
            <input className="input" autoCorrect="off" autoCapitalize="off" autoComplete="off" spellCheck={false} placeholder="Team (optional)" value={memberTeam} onChange={(e) => setMemberTeam(e.target.value)} />
            <input className="input mono" autoCorrect="off" autoCapitalize="off" autoComplete="off" spellCheck={false} placeholder="Branch scopes (optional, e.g. main, team/*)" value={memberBranches} onChange={(e) => setMemberBranches(e.target.value)} />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setInviteOpen(false)}>Cancel</button>
              <button type="submit" className="btn btn-primary" disabled={busy || !memberNodeId.trim()}>Send Invite</button>
            </div>
          </form>
        </div>
      )}

      {teamSheetOpen && (
        <div className="modal-backdrop" style={{ paddingTop: 0, alignItems: "center" }} onClick={() => setTeamSheetOpen(false)}>
          <form
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
            onSubmit={async (e) => {
              e.preventDefault();
              if (!teamName.trim() || !teamLead.trim() || busy) return;
              await onCreateTeam(teamName.trim(), teamLead.trim(), teamBranches.split(",").map((s) => s.trim()).filter(Boolean));
              setTeamName("");
              setTeamLead("");
              setTeamSheetOpen(false);
            }}
            style={{
              width: "min(440px, 92vw)",
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <h3 className="card-title">New Team</h3>
            <input autoFocus className="input" autoCorrect="off" autoCapitalize="off" autoComplete="off" spellCheck={false} placeholder="Team name" value={teamName} onChange={(e) => setTeamName(e.target.value)} required />
            <input className="input mono" autoCorrect="off" autoCapitalize="off" autoComplete="off" spellCheck={false} placeholder="Lead Device ID" value={teamLead} onChange={(e) => setTeamLead(e.target.value)} required />
            <input className="input mono" autoCorrect="off" autoCapitalize="off" autoComplete="off" spellCheck={false} placeholder="Allowed branches (team/*)" value={teamBranches} onChange={(e) => setTeamBranches(e.target.value)} />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setTeamSheetOpen(false)}>Cancel</button>
              <button type="submit" className="btn btn-primary" disabled={busy || !teamName.trim() || !teamLead.trim()}>Create Team</button>
            </div>
          </form>
        </div>
      )}

      {ruleSheetOpen && (
        <div className="modal-backdrop" style={{ paddingTop: 0, alignItems: "center" }} onClick={() => setRuleSheetOpen(false)}>
          <form
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
            onSubmit={async (e) => {
              e.preventDefault();
              if (!rulePattern.trim() || busy) return;
              await onProtectBranch(rulePattern.trim(), ruleRole, ruleMinApprovals, ruleTeams.split(",").map((s) => s.trim()).filter(Boolean));
              setRuleSheetOpen(false);
            }}
            style={{
              width: "min(440px, 92vw)",
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <h3 className="card-title">Add Branch Rule</h3>
            <input autoFocus className="input mono" autoCorrect="off" autoCapitalize="off" autoComplete="off" spellCheck={false} placeholder="Branch pattern (e.g. main)" value={rulePattern} onChange={(e) => setRulePattern(e.target.value)} required />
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
              background: "var(--bg-elevated)",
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

      {leaveModalOpen && onLeaveRepo && (
        <div className="modal-backdrop" style={{ paddingTop: 0, alignItems: "center" }} onClick={() => setLeaveModalOpen(false)}>
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Leave and remove repository"
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "min(440px, 92vw)",
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-strong)",
              borderRadius: "var(--radius-lg)",
              padding: 20,
              display: "flex",
              flexDirection: "column",
              gap: 14,
            }}
          >
            <div>
              <h3 className="card-title">Leave repository &amp; remove from Alpha?</h3>
              <p className="card-subtitle" style={{ marginTop: 6 }}>
                Immediately disconnects your node from this repository, stops P2P sync, unregisters it from your projects, and locks the vault. No permission from other peers is required.
              </p>
            </div>
            <label
              style={{
                display: "flex",
                alignItems: "flex-start",
                gap: 8,
                cursor: "pointer",
                fontSize: 12.5,
                color: "var(--text-secondary)",
                lineHeight: 1.4,
              }}
            >
              <input
                type="checkbox"
                checked={leaveDeleteVault}
                onChange={(e) => setLeaveDeleteVault(e.target.checked)}
                style={{ marginTop: 2 }}
              />
              <span>
                Also delete local <span className="mono">.alpha</span> vault &amp; keys from disk (keeps working source files)
              </span>
            </label>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setLeaveModalOpen(false)}>
                Cancel
              </button>
              <button
                type="button"
                autoFocus
                className="btn btn-destructive"
                disabled={busy}
                onClick={async () => {
                  const del = leaveDeleteVault;
                  setLeaveModalOpen(false);
                  await onLeaveRepo(true, del);
                }}
              >
                Leave &amp; Remove Repo
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
