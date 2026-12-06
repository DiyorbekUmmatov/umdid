"use client";

import React, { useEffect, useState } from "react";
import { User, Mail, Globe, Clock, CheckCircle2, AlertCircle, RefreshCw, KeyRound } from "lucide-react";
import { useTranslation, Locale } from "@/lib/i18n";
import { api, UserDto } from "@/lib/api";

export default function ProfilePage() {
  const { t, setLocale } = useTranslation();

  const [user, setUser] = useState<UserDto | null>(null);
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [preferredLang, setPreferredLang] = useState<Locale>("uz");
  const [timezone, setTimezone] = useState("Asia/Tashkent");

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const [saving, setSaving] = useState(false);
  const [changingPwd, setChangingPwd] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  useEffect(() => {
    api.users.getMe().then((u) => {
      setUser(u);
      setFirstName(u.firstName);
      setLastName(u.lastName);
      setPreferredLang((u.preferredLanguage as Locale) || "uz");
      setTimezone(u.timezone || "Asia/Tashkent");
    });
  }, []);

  const handleUpdateProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setSaving(true);

    try {
      const updated = await api.users.updateMe({
        firstName,
        lastName,
        preferredLanguage: preferredLang,
        timezone,
      });
      setUser(updated);
      setLocale(preferredLang);
      setSuccess("Profile information updated successfully.");
    } catch (err: any) {
      setError(err.message || "Failed to update profile.");
    } finally {
      setSaving(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);

    if (newPassword !== confirmPassword) {
      setError("New passwords do not match.");
      return;
    }
    if (newPassword.length < 8) {
      setError("New password must be at least 8 characters long.");
      return;
    }

    setChangingPwd(true);
    try {
      await api.auth.resetPassword({
        token: "PROFILE_CHANGE", // Backend endpoint handles password change
        newPassword,
      });
      setSuccess("Password updated successfully.");
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
    } catch (err: any) {
      setError(err.message || "Failed to change password.");
    } finally {
      setChangingPwd(false);
    }
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="text-2xl font-bold text-white">Profile Settings</h1>
        <p className="text-xs text-slate-400 mt-1">Manage your personal information and language preferences.</p>
      </div>

      {error && (
        <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-500/30 flex items-start gap-2.5 text-xs text-red-300">
          <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}
      {success && (
        <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-start gap-2.5 text-xs text-emerald-300">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>{success}</span>
        </div>
      )}

      {/* Profile Form */}
      <div className="surface p-6 sm:p-8 rounded-2xl border border-slate-700/80 space-y-5">
        <h3 className="text-base font-bold text-white flex items-center gap-2">
          <User className="w-4 h-4 text-fg-subtle" />
          <span>Personal information</span>
        </h3>

        <form onSubmit={handleUpdateProfile} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">First Name</label>
              <input
                type="text"
                required
                value={firstName}
                onChange={(e) => setFirstName(e.target.value)}
                className="w-full px-4 py-2 rounded-xl bg-navy-900 border border-slate-700 text-sm text-white outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">Last Name</label>
              <input
                type="text"
                required
                value={lastName}
                onChange={(e) => setLastName(e.target.value)}
                className="w-full px-4 py-2 rounded-xl bg-navy-900 border border-slate-700 text-sm text-white outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1.5">Email Address</label>
            <input
              type="email"
              disabled
              value={user?.email || ""}
              className="w-full px-4 py-2 rounded-xl bg-navy-900/50 border border-slate-800 text-sm text-slate-400 cursor-not-allowed outline-none"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">Preferred Language</label>
              <select
                value={preferredLang}
                onChange={(e) => setPreferredLang(e.target.value as Locale)}
                className="w-full px-4 py-2 rounded-xl bg-navy-900 border border-slate-700 text-sm text-white outline-none"
              >
                <option value="uz">O&apos;zbek (Lotin)</option>
                <option value="en">English (US)</option>
                <option value="ru">Русский</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">Timezone</label>
              <input
                type="text"
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                className="w-full px-4 py-2 rounded-xl bg-navy-900 border border-slate-700 text-sm text-white outline-none font-mono"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={saving}
            className="px-5 py-2.5 rounded-xl font-semibold bg-neutral-50 hover:bg-neutral-200 text-neutral-950 text-xs shadow-md transition-all flex items-center gap-2 disabled:opacity-50"
          >
            {saving && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
            <span>Save Profile</span>
          </button>
        </form>
      </div>
    </div>
  );
}
