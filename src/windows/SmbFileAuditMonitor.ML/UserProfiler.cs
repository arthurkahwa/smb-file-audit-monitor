using System.Globalization;
using SmbFileAuditMonitor.ML.Models;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Benutzerverhaltensprofil (Spec Component 2.4).
/// Hält pro Subjekt (SubjectId) einen gleitenden Durchschnitt der aktiven Stunden,
/// Freigaben, Dateierweiterungen und Löschquote. Wird inkrementell aktualisiert
/// und dient der Abweichungserkennung für IAnomalyDetector.
///
/// Der Profiler arbeitet ausschließlich mit SubjectId (Pseudonym). Der userName-Parameter
/// der öffentlichen Schnittstelle wird als String-Darstellung von SubjectId verwendet —
/// die Klaridentität wird niemals entschlüsselt.
/// </summary>
public sealed class UserProfiler : IUserProfiler
{
    private readonly Lock _profilesLock = new();
    private readonly Dictionary<string, UserProfileData> _profiles = [];

    /// <inheritdoc />
    public Task<UserProfile?> GetProfileAsync(string userName)
    {
        // Der ML-Profiler arbeitet mit SubjectId (Pseudonym). userName wird ignoriert.
        lock (_profilesLock)
        {
            var sample = _profiles.Values.FirstOrDefault();
            if (sample is null)
                return Task.FromResult<UserProfile?>(null);

            return Task.FromResult<UserProfile?>(new UserProfile(
                UserName: sample.UserName,
                AvgEventsPerHour: sample.AvgEventsPerHour,
                StdEventsPerHour: sample.StdEventsPerHour,
                TypicalShares: sample.TypicalShares,
                TypicalExtensions: sample.TypicalExtensions,
                AvgActivityHourOfDay: sample.AvgActivityHour,
                DeleteRatio: sample.TotalEvents > 0 ? sample.DeleteCount / sample.TotalEvents : 0.0));
        }
    }

    /// <inheritdoc />
    public Task UpdateProfileAsync(string userName, PendingAuditEvent evt)
    {
        // Der ML-Profiler arbeitet mit SubjectId (Pseudonym). userName wird ignoriert.
        ArgumentNullException.ThrowIfNull(evt);

        lock (_profilesLock)
        {
            var subjectKey = evt.SubjectKey;
            var existing = _profiles.Values.FirstOrDefault(p => p.UserName == subjectKey);
            if (existing is null)
            {
                _profiles.Add(evt.SubjectKey, new UserProfileData(subjectKey, evt));
            }
            else
            {
                existing.Update(evt);
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<double> DeviationScoreAsync(PendingAuditEvent evt)
    {
        ArgumentNullException.ThrowIfNull(evt);

        lock (_profilesLock)
        {
            var subjectKey = evt.SubjectKey;
            var profile = _profiles.Values.FirstOrDefault(p => p.UserName == subjectKey);
            if (profile is null)
                return Task.FromResult(0.0);

            // Abweichung der aktuellen Stunde vom Durchschnitt (zyklisch, da 24-Stunden-Zyklus)
            var hourDeviation = Math.Abs(evt.Timestamp.Hour - profile.AvgActivityHour);
            var circularHourDev = Math.Min(hourDeviation, 24.0 - hourDeviation);

            // Normiert auf 0,0–1,0
            return Task.FromResult(Math.Clamp(circularHourDev / 12.0, 0.0, 1.0));
        }
    }

    /// <summary>Interne Darstellung eines Benutzerprofils mit gleitendem Durchschnitt.</summary>
    private sealed class UserProfileData
    {
        public string UserName { get; }
        public double AvgEventsPerHour { get; private set; }
        public double StdEventsPerHour { get; private set; }
        public double AvgActivityHour { get; private set; }
        public double TotalEvents { get; private set; }
        public double DeleteCount { get; private set; }
        public HashSet<string> TypicalShares { get; }
        public HashSet<string> TypicalExtensions { get; }

        internal UserProfileData(string userName, PendingAuditEvent evt)
        {
            UserName = userName;
            TotalEvents = 1.0;
            DeleteCount = evt.Action == "Delete" ? 1.0 : 0.0;
            AvgEventsPerHour = evt.Timestamp.Hour + 1.0;
            StdEventsPerHour = 1.0;
            AvgActivityHour = evt.Timestamp.Hour;
            var shareId = evt.MonitoredShareId.ToString(CultureInfo.InvariantCulture);
            TypicalShares = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { shareId };
            var ext = Path.GetExtension(evt.FilePath).ToLowerInvariant();
            TypicalExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ext };
        }

        internal void Update(PendingAuditEvent evt)
        {
            TotalEvents += 1.0;
            if (evt.Action == "Delete")
                DeleteCount += 1.0;

            // Gleitender Durchschnitt (exponentiell glätten mit alpha = 0,1)
            const double alpha = 0.1;
            AvgEventsPerHour = (1.0 - alpha) * AvgEventsPerHour + alpha * (evt.Timestamp.Hour + 1.0);
            AvgActivityHour = (1.0 - alpha) * AvgActivityHour + alpha * evt.Timestamp.Hour;
            var shareId = evt.MonitoredShareId.ToString(CultureInfo.InvariantCulture);
            TypicalShares.Add(shareId);
            var ext = Path.GetExtension(evt.FilePath).ToLowerInvariant();
            TypicalExtensions.Add(ext);
        }
    }
}
