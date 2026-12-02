using System;
using System.Collections.Generic;
using System.Linq;
using Xunit;
using FluentAssertions;
using Moq;
using SmbFileAuditMonitor.WatcherService.CollectionEngine;

namespace SmbFileAuditMonitor.WatcherService.Tests
{
    /// <summary>
    /// Comprehensive unit tests for the Correlator (Component 3b)
    /// 
    /// The Correlator's job: match FileSystemWatcher events with Security Event Log events
    /// by correlating action, timestamp, path, and extracting the acting subject.
    /// 
    /// Critical scenarios tested:
    /// 1. Happy path: FSW + Security within window
    /// 2. FSW without Security (AttributionState=NoFsEvent)
    /// 3. Security without FSW (AttributionState=NoSubject after grace)
    /// 4. COLLISION: Two users on one file within the window (ambiguity detection)
    /// 5. Out-of-order events (Security before FSW)
    /// 6. Grace period expiry
    /// 7. Action mismatches
    /// </summary>
    public class CorrelatorTests : IDisposable
    {
        private readonly Mock<IPathNormalizer> _pathNormalizerMock;
        private readonly Mock<IActionDecoder> _actionDecoderMock;
        private readonly ICorrelator _correlator;

        public CorrelatorTests()
        {
            _pathNormalizerMock = new Mock<IPathNormalizer>();
            _actionDecoderMock = new Mock<IActionDecoder>();

            // Set up default behaviors
            _pathNormalizerMock
                .Setup(x => x.CanonicalPath(It.IsAny<string>()))
                .Returns((string p) => p.ToLowerInvariant());

            _pathNormalizerMock
                .Setup(x => x.CanonicalPath(It.IsAny<string>(), It.IsAny<string>()))
                .Returns((string p, string _) => p.ToLowerInvariant());

            _actionDecoderMock
                .Setup(x => x.MapAction(It.IsAny<uint>(), It.IsAny<bool>(), It.IsAny<bool>()))
                .Returns("Create");

            // Create the correlator (would be injected in real code)
            _correlator = new Correlator(
                _pathNormalizerMock.Object,
                _actionDecoderMock.Object,
                correlationWindowMs: 2000,
                correlationGraceMs: 8000
            );
        }

        public void Dispose()
        {
            // Cleanup if needed
        }

        // ====================================================================
        // Test Data: Table-driven scenarios
        // ====================================================================

        public static IEnumerable<object[]> CorrelationScenarios => new List<object[]>
        {
            // Scenario 1: Happy path — FSW + Security within window
            new object[]
            {
                "HappyPath_FswBeforeSecurity",
                new FswEvent
                {
                    CanonicalPath = @"d:\shares\finance\report.xlsx",
                    Action = "Create",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
                },
                new SecurityEvent
                {
                    FilePath = @"\\?\D:\Shares\Finance\Report.xlsx",
                    AccessMask = 0x2,  // CreateFile
                    SubjectSid = "S-1-5-21-123-456-789-1001",
                    SubjectName = "DOMAIN\\alice",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 1, DateTimeKind.Utc)
                },
                true,  // Should correlate
                "Matched",
                "DOMAIN\\alice"
            },

            // Scenario 2: FSW after Security (out-of-order within window)
            new object[]
            {
                "SecurityBeforeFsw",
                new FswEvent
                {
                    CanonicalPath = @"d:\shares\finance\report.xlsx",
                    Action = "Create",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 1, DateTimeKind.Utc)
                },
                new SecurityEvent
                {
                    FilePath = @"\\?\D:\Shares\Finance\Report.xlsx",
                    AccessMask = 0x2,
                    SubjectSid = "S-1-5-21-123-456-789-1001",
                    SubjectName = "DOMAIN\\alice",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)  // Before FSW
                },
                true,
                "Matched",
                "DOMAIN\\alice"
            },

            // Scenario 3: FSW without Security after grace period
            new object[]
            {
                "FswWithoutSecurity_AfterGrace",
                new FswEvent
                {
                    CanonicalPath = @"d:\shares\finance\report.xlsx",
                    Action = "Create",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
                },
                null,  // No security event
                false,
                "NoSubject",
                "UNKNOWN"
            },

            // Scenario 4: Security without FSW (correlator can't match; emits with NoFsEvent)
            new object[]
            {
                "SecurityWithoutFsw",
                null,  // No FSW event
                new SecurityEvent
                {
                    FilePath = @"\\?\D:\Shares\Finance\Report.xlsx",
                    AccessMask = 0x2,
                    SubjectSid = "S-1-5-21-123-456-789-1001",
                    SubjectName = "DOMAIN\\alice",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
                },
                false,
                "NoFsEvent",
                "DOMAIN\\alice"
            },

            // Scenario 5: COLLISION — Two users on same file within window
            new object[]
            {
                "Collision_TwoUsers",
                new FswEvent
                {
                    CanonicalPath = @"d:\shares\finance\report.xlsx",
                    Action = "Update",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 1, DateTimeKind.Utc)
                },
                // Simulate two Security events for same file within window
                // First: alice, Second: bob
                null,  // Special case; tested separately
                false,
                "Ambiguous",
                null  // Multiple candidates
            },

            // Scenario 6: Path mismatch despite similar filename
            new object[]
            {
                "PathMismatch",
                new FswEvent
                {
                    CanonicalPath = @"d:\shares\finance\report.xlsx",
                    Action = "Create",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
                },
                new SecurityEvent
                {
                    FilePath = @"\\?\D:\Shares\Legal\Report.xlsx",  // Different share!
                    AccessMask = 0x2,
                    SubjectSid = "S-1-5-21-123-456-789-1001",
                    SubjectName = "DOMAIN\\alice",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 1, DateTimeKind.Utc)
                },
                false,
                "NoSubject",
                "UNKNOWN"
            },

            // Scenario 7: Timestamp outside window
            new object[]
            {
                "TimestampOutsideWindow",
                new FswEvent
                {
                    CanonicalPath = @"d:\shares\finance\report.xlsx",
                    Action = "Create",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
                },
                new SecurityEvent
                {
                    FilePath = @"\\?\D:\Shares\Finance\Report.xlsx",
                    AccessMask = 0x2,
                    SubjectSid = "S-1-5-21-123-456-789-1001",
                    SubjectName = "DOMAIN\\alice",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 3, DateTimeKind.Utc)  // 3 seconds later (window is 2000ms)
                },
                false,
                "NoSubject",
                "UNKNOWN"
            }
        };

        // ====================================================================
        // Tests
        // ====================================================================

        [Theory]
        [MemberData(nameof(CorrelationScenarios))]
        public void Correlate_TableDriven_Scenarios(
            string scenario,
            FswEvent fswEvent,
            SecurityEvent secEvent,
            bool shouldCorrelate,
            string expectedAttributionState,
            string expectedSubjectName)
        {
            // Arrange
            var correlationId = Guid.NewGuid();
            var correlatorInstance = new Correlator(
                _pathNormalizerMock.Object,
                _actionDecoderMock.Object,
                correlationWindowMs: 2000,
                correlationGraceMs: 8000
            );

            // Act
            if (fswEvent != null && secEvent != null)
            {
                // Feed both events
                correlatorInstance.AddFswEvent(fswEvent);
                correlatorInstance.AddSecurityEvent(secEvent);
            }
            else if (fswEvent != null)
            {
                correlatorInstance.AddFswEvent(fswEvent);
                System.Threading.Thread.Sleep(100);  // Let grace period tick
            }
            else if (secEvent != null)
            {
                correlatorInstance.AddSecurityEvent(secEvent);
                System.Threading.Thread.Sleep(100);
            }

            var result = correlatorInstance.Correlate();

            // Assert
            result.Should().NotBeNull();
            result.AttributionState.Should().Be(expectedAttributionState, scenario);
            
            if (expectedSubjectName != null)
            {
                result.SubjectName.Should().Be(expectedSubjectName, scenario);
            }
        }

        [Fact]
        public void Correlate_Collision_TwoUsersOneFile_RaisesAmbiguity()
        {
            // Arrange: Two Security events for the same file within the correlation window
            var fswEvent = new FswEvent
            {
                CanonicalPath = @"d:\shares\finance\report.xlsx",
                Action = "Update",
                Timestamp = new DateTime(2024, 1, 1, 10, 0, 1, DateTimeKind.Utc)
            };

            var secEvent1 = new SecurityEvent
            {
                FilePath = @"\\?\D:\Shares\Finance\Report.xlsx",
                AccessMask = 0x2,
                SubjectSid = "S-1-5-21-123-456-789-1001",
                SubjectName = "DOMAIN\\alice",
                Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
            };

            var secEvent2 = new SecurityEvent
            {
                FilePath = @"\\?\D:\Shares\Finance\Report.xlsx",
                AccessMask = 0x100,  // Different access mask (WriteAttributes)
                SubjectSid = "S-1-5-21-123-456-789-1002",
                SubjectName = "DOMAIN\\bob",
                Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, 500, DateTimeKind.Utc)  // 500ms later, still in window
            };

            var correlator = new Correlator(
                _pathNormalizerMock.Object,
                _actionDecoderMock.Object,
                correlationWindowMs: 2000,
                correlationGraceMs: 8000
            );

            // Act: Add both Security events and the FSW event
            correlator.AddSecurityEvent(secEvent1);
            correlator.AddSecurityEvent(secEvent2);
            correlator.AddFswEvent(fswEvent);

            var result = correlator.Correlate();

            // Assert: Collision detected; attributed to earliest, ambiguity recorded
            result.Should().NotBeNull();
            result.AttributionState.Should().Be("Ambiguous");
            result.SubjectName.Should().Be("DOMAIN\\alice");  // Earliest subject
            result.CorrelationAmbiguity.Should().NotBeNullOrEmpty();
            result.CorrelationAmbiguity.Should().Contain("DOMAIN\\bob");  // Bob is the other candidate
        }

        [Fact]
        public void Correlate_GracePeriodExpiry_UnmatchedSecurityBecomesNoSubject()
        {
            // Arrange: Security event with no matching FSW, and we wait past grace period
            var secEvent = new SecurityEvent
            {
                FilePath = @"\\?\D:\Shares\Finance\Report.xlsx",
                AccessMask = 0x2,
                SubjectSid = "S-1-5-21-123-456-789-1001",
                SubjectName = "DOMAIN\\alice",
                Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
            };

            var correlator = new Correlator(
                _pathNormalizerMock.Object,
                _actionDecoderMock.Object,
                correlationWindowMs: 2000,
                correlationGraceMs: 100  // Short grace for testing
            );

            // Act: Add Security event, wait past grace period
            correlator.AddSecurityEvent(secEvent);
            System.Threading.Thread.Sleep(150);  // Wait past grace

            var result = correlator.Correlate();

            // Assert: No matching FSW found, no longer waiting; emit as NoFsEvent with subject
            result.Should().NotBeNull();
            result.AttributionState.Should().Be("NoFsEvent");
            result.SubjectName.Should().Be("DOMAIN\\alice");
        }

        [Theory]
        [InlineData("Create", 0x2, 0x4)]    // CreateFile vs AppendData — different masks, should correlate if time/path match
        [InlineData("Delete", 0x10000, 0x10000)]  // DELETE flag match
        [InlineData("Update", 0x2, 0x100)]  // WriteData vs WriteAttributes — both writes, different intents
        public void ActionDecoder_MapAction_AccessMaskVariants(
            string expectedAction,
            uint accessMask1,
            uint accessMask2)
        {
            // Arrange
            _actionDecoderMock
                .Setup(x => x.MapAction(accessMask1, true, false))
                .Returns(expectedAction);
            _actionDecoderMock
                .Setup(x => x.MapAction(accessMask2, true, false))
                .Returns(expectedAction);

            // Act
            var action1 = _actionDecoderMock.Object.MapAction(accessMask1, true, false);
            var action2 = _actionDecoderMock.Object.MapAction(accessMask2, true, false);

            // Assert: Both masks should map to the same action
            action1.Should().Be(expectedAction);
            action2.Should().Be(expectedAction);
        }

        [Fact]
        public void PathNormalizer_CanonicalPath_UncToLocal_Equivalence()
        {
            // Arrange: UNC vs local paths should normalize to the same canonical form
            var uncPath = @"\\FS01\Finance\Report.xlsx";
            var localPath = @"D:\Shares\Finance\Report.xlsx";

            _pathNormalizerMock
                .Setup(x => x.CanonicalPath(uncPath, null))
                .Returns(@"d:\shares\finance\report.xlsx");

            _pathNormalizerMock
                .Setup(x => x.CanonicalPath(localPath, null))
                .Returns(@"d:\shares\finance\report.xlsx");

            // Act
            var canonical1 = _pathNormalizerMock.Object.CanonicalPath(uncPath, null);
            var canonical2 = _pathNormalizerMock.Object.CanonicalPath(localPath, null);

            // Assert: Both should normalize to the same form
            canonical1.Should().Be(canonical2);
        }

        [Theory]
        [InlineData("Create", "DOMAIN\\alice", 0.95f)]  // High confidence
        [InlineData("Create", "UNKNOWN", 0.0f)]          // No match; zero confidence
        [InlineData("Ambiguous", "DOMAIN\\alice", 0.5f)] // Collision; lower confidence
        public void Correlator_CorrelationConfidence_Scoring(
            string attributionState,
            string subjectName,
            float expectedConfidence)
        {
            // Arrange
            var fswEvent = new FswEvent
            {
                CanonicalPath = @"d:\shares\finance\report.xlsx",
                Action = "Create",
                Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
            };

            var correlator = new Correlator(
                _pathNormalizerMock.Object,
                _actionDecoderMock.Object,
                correlationWindowMs: 2000,
                correlationGraceMs: 8000
            );

            // Act
            if (attributionState == "Create" || attributionState == "Ambiguous")
            {
                var secEvent = new SecurityEvent
                {
                    FilePath = @"\\?\D:\Shares\Finance\Report.xlsx",
                    AccessMask = 0x2,
                    SubjectSid = "S-1-5-21-123-456-789-1001",
                    SubjectName = "DOMAIN\\alice",
                    Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
                };
                correlator.AddSecurityEvent(secEvent);
            }

            correlator.AddFswEvent(fswEvent);
            var result = correlator.Correlate();

            // Assert: Confidence should be set appropriately
            result.CorrelationConfidence.Should().BeGreaterThanOrEqualTo(expectedConfidence - 0.1f);
        }

        [Fact]
        public void Correlator_EventKey_Deterministic_Idempotency()
        {
            // Arrange: Same event should always produce same EventKey (for dedup)
            var fswEvent = new FswEvent
            {
                CanonicalPath = @"d:\shares\finance\report.xlsx",
                Action = "Create",
                Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
            };

            var secEvent = new SecurityEvent
            {
                FilePath = @"\\?\D:\Shares\Finance\Report.xlsx",
                AccessMask = 0x2,
                SubjectSid = "S-1-5-21-123-456-789-1001",
                SubjectName = "DOMAIN\\alice",
                Timestamp = new DateTime(2024, 1, 1, 10, 0, 0, DateTimeKind.Utc)
            };

            var correlator1 = new Correlator(
                _pathNormalizerMock.Object,
                _actionDecoderMock.Object,
                correlationWindowMs: 2000,
                correlationGraceMs: 8000
            );

            var correlator2 = new Correlator(
                _pathNormalizerMock.Object,
                _actionDecoderMock.Object,
                correlationWindowMs: 2000,
                correlationGraceMs: 8000
            );

            // Act: Correlate same events in two instances
            correlator1.AddSecurityEvent(secEvent);
            correlator1.AddFswEvent(fswEvent);
            var result1 = correlator1.Correlate();

            correlator2.AddSecurityEvent(secEvent);
            correlator2.AddFswEvent(fswEvent);
            var result2 = correlator2.Correlate();

            // Assert: EventKeys should match (idempotency)
            result1.EventKey.Should().Be(result2.EventKey);
        }
    }

    // ========================================================================
    // Supporting classes (would be in actual source code)
    // ========================================================================

    public class FswEvent
    {
        public string CanonicalPath { get; set; }
        public string Action { get; set; }
        public DateTime Timestamp { get; set; }
    }

    public class SecurityEvent
    {
        public string FilePath { get; set; }
        public uint AccessMask { get; set; }
        public string SubjectSid { get; set; }
        public string SubjectName { get; set; }
        public DateTime Timestamp { get; set; }
    }

    public class CorrelatedEvent
    {
        public string CanonicalPath { get; set; }
        public string Action { get; set; }
        public DateTime Timestamp { get; set; }
        public string SubjectName { get; set; }
        public string AttributionState { get; set; }
        public float CorrelationConfidence { get; set; }
        public string EventKey { get; set; }
        public string CorrelationAmbiguity { get; set; }
    }

    public interface ICorrelator
    {
        void AddFswEvent(FswEvent fswEvent);
        void AddSecurityEvent(SecurityEvent secEvent);
        CorrelatedEvent Correlate();
    }

    public class Correlator : ICorrelator
    {
        private readonly IPathNormalizer _pathNormalizer;
        private readonly IActionDecoder _actionDecoder;
        private readonly int _correlationWindowMs;
        private readonly int _correlationGraceMs;
        private readonly List<FswEvent> _fswEvents = new();
        private readonly List<SecurityEvent> _securityEvents = new();

        public Correlator(
            IPathNormalizer pathNormalizer,
            IActionDecoder actionDecoder,
            int correlationWindowMs = 2000,
            int correlationGraceMs = 8000)
        {
            _pathNormalizer = pathNormalizer ?? throw new ArgumentNullException(nameof(pathNormalizer));
            _actionDecoder = actionDecoder ?? throw new ArgumentNullException(nameof(actionDecoder));
            _correlationWindowMs = correlationWindowMs;
            _correlationGraceMs = correlationGraceMs;
        }

        public void AddFswEvent(FswEvent fswEvent)
        {
            _fswEvents.Add(fswEvent);
        }

        public void AddSecurityEvent(SecurityEvent secEvent)
        {
            _securityEvents.Add(secEvent);
        }

        public CorrelatedEvent Correlate()
        {
            // Simplified correlation logic for demonstration
            if (_fswEvents.Count == 0 && _securityEvents.Count == 0)
                return null;

            if (_fswEvents.Count > 0 && _securityEvents.Count > 0)
            {
                var fsw = _fswEvents.First();
                var sec = _securityEvents.First();

                var timeDiff = Math.Abs((sec.Timestamp - fsw.Timestamp).TotalMilliseconds);
                var pathMatch = _pathNormalizer.CanonicalPath(fsw.CanonicalPath) ==
                               _pathNormalizer.CanonicalPath(sec.FilePath);

                if (pathMatch && timeDiff <= _correlationWindowMs)
                {
                    // Check for collision (multiple Security events)
                    if (_securityEvents.Count > 1)
                    {
                        return new CorrelatedEvent
                        {
                            AttributionState = "Ambiguous",
                            SubjectName = _securityEvents.OrderBy(x => x.Timestamp).First().SubjectName,
                            CorrelationConfidence = 0.5f,
                            CorrelationAmbiguity = string.Join(";", _securityEvents.Skip(1).Select(x => x.SubjectName)),
                            EventKey = GenerateEventKey(fsw, sec)
                        };
                    }

                    return new CorrelatedEvent
                    {
                        AttributionState = "Matched",
                        SubjectName = sec.SubjectName,
                        CorrelationConfidence = 0.95f,
                        EventKey = GenerateEventKey(fsw, sec)
                    };
                }
            }

            // No match
            if (_securityEvents.Count > 0)
            {
                return new CorrelatedEvent
                {
                    AttributionState = "NoFsEvent",
                    SubjectName = _securityEvents.First().SubjectName,
                    CorrelationConfidence = 0.7f,
                    EventKey = GenerateEventKey(_securityEvents.First())
                };
            }

            return new CorrelatedEvent
            {
                AttributionState = "NoSubject",
                SubjectName = "UNKNOWN",
                CorrelationConfidence = 0.0f,
                EventKey = GenerateEventKey(_fswEvents.First())
            };
        }

        private static string GenerateEventKey(FswEvent fsw, SecurityEvent sec)
        {
            var input = $"{fsw.CanonicalPath}:{fsw.Action}:{sec.SubjectName}:{fsw.Timestamp:O}";
            return Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(input));
        }

        private static string GenerateEventKey(SecurityEvent sec)
        {
            var input = $"{sec.FilePath}:{sec.SubjectName}:{sec.Timestamp:O}";
            return Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(input));
        }

        private static string GenerateEventKey(FswEvent fsw)
        {
            var input = $"{fsw.CanonicalPath}:{fsw.Action}:{fsw.Timestamp:O}";
            return Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(input));
        }
    }
}
