#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Diagnostics;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using Sigyll.Common.Security;
using Sigyll.Common.Services.Audit;

namespace Sigyll.Pkcs11.Terminal;

/// <summary>
/// A command line onto PKCS #11 libraries, for an Admin to see what a token offers and check that it signs. It only
/// looks: slots, tokens, mechanisms and objects (attributes, never key material), plus a self-test that makes a
/// temporary key, signs and verifies with it, and destroys it. It never initializes a token, sets a PIN, or creates
/// or deletes anything else. Only libraries named in configuration can be loaded, and the PIN is typed for each
/// login and kept only for that call. One instance per Blazor circuit.
/// </summary>
public sealed class Pkcs11Terminal : IDisposable
{
    public const string SigningLibraryName = "signing";
    internal const string SelfTestLabelPrefix = "sigyll-selftest-";

    private readonly Pkcs11Options _options;
    private readonly IOperatorContext _operator;
    private readonly AuditTrail _audit;
    private readonly ILogger<Pkcs11Terminal> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private Pkcs11LibraryEntry? _entry;
    private IPkcs11Library? _library;
    private ISession? _session;
    private int _sessionSlot;
    private string? _sessionToken;
    private int? _pendingLoginSlot;

    public Pkcs11Terminal(IOptions<Pkcs11Options> options, IOperatorContext operatorContext, AuditTrail audit,
        ILogger<Pkcs11Terminal> logger)
    {
        _options = options.Value;
        _operator = operatorContext;
        _audit = audit;
        _logger = logger;
    }

    /// <summary>The prompt: the loaded library and, once logged in, the token.</summary>
    public string Prompt => _entry == null
        ? "pkcs11> "
        : _sessionToken == null ? $"pkcs11:{_entry.Name}> " : $"pkcs11:{_entry.Name}:{_sessionToken}> ";

    /// <summary>The libraries this terminal may load: Sigyll's signing library, then <c>Pkcs11:TerminalLibraries</c>.</summary>
    public async Task<IReadOnlyList<Pkcs11LibraryEntry>> GetLibrariesAsync()
    {
        await _operator.DemandAsync(Permission.Administer);
        return Libraries();
    }

    /// <summary>Runs one command line.</summary>
    public async Task<TerminalResult> RunAsync(string commandLine, CancellationToken ct = default)
    {
        var actor = await _operator.DemandAsync(Permission.Administer);
        var output = new TerminalOutput();
        output.Command(Prompt + commandLine);
        var words = CommandLine.Split(commandLine);
        if (words.Count == 0)
            return new TerminalResult(output.Lines);

        var command = words[0].ToLowerInvariant();
        var args = words.Skip(1).ToArray();
        _pendingLoginSlot = null;

        await _gate.WaitAsync(ct);
        try
        {
            _logger.LogInformation("PKCS #11 terminal: {Actor} ran '{Command}'", actor.Name, command);
            switch (command)
            {
                case "help" or "?": Help(output); break;
                case "clear" or "cls": return new TerminalResult([], Clear: true);
                case "libraries" or "libs": ListLibraries(output); break;
                case "use": await Task.Run(() => Use(output, args), ct); break;
                case "info": Run(output, () => LibraryInfo(output)); break;
                case "slots": await RunAsync(output, () => Slots(output)); break;
                case "token": await RunAsync(output, () => Token(output, args)); break;
                case "mechanisms" or "mechs": await RunAsync(output, () => Mechanisms(output, args)); break;
                case "objects" or "ls": await RunAsync(output, () => Objects(output, args)); break;
                case "status": Status(output); break;
                case "logout": Logout(output); break;
                case "login":
                    var start = await RunAsync(output, () => BeginLogin(output, args));
                    if (start?.SharedDetail != null)
                        await _audit.RecordAsync(actor, AuditActions.Pkcs11TerminalLogin,
                            new AuditTarget("Pkcs11Token", null, _sessionToken), start.SharedDetail, true, ct);
                    return new TerminalResult(output.Lines, start?.PinPrompt);
                case "selftest" or "self-test":
                    await SelfTestAsync(output, actor, args, ct);
                    break;
                default:
                    output.Error($"Unknown command '{words[0]}'. Type help for the list.");
                    break;
            }
        }
        finally
        {
            _gate.Release();
        }

        return new TerminalResult(output.Lines);
    }

    /// <summary>
    /// Finishes the <c>login</c> that asked for a PIN. The PIN is passed to the token and dropped: it is not stored,
    /// logged, echoed or written to the audit trail.
    /// </summary>
    public async Task<TerminalResult> LoginAsync(string pin, CancellationToken ct = default)
    {
        var actor = await _operator.DemandAsync(Permission.Administer);
        var output = new TerminalOutput();
        await _gate.WaitAsync(ct);
        try
        {
            if (_pendingLoginSlot is not { } slotIndex || _library == null || _entry == null)
            {
                output.Error("No login is waiting for a PIN. Run login <slot> first.");
                return new TerminalResult(output.Lines);
            }
            _pendingLoginSlot = null;

            if (string.IsNullOrEmpty(pin))
            {
                output.Warn("No PIN entered; not logged in.");
                return new TerminalResult(output.Lines);
            }

            string? tokenLabel = null;
            string? detail = null;
            var succeeded = false;
            try
            {
                await Task.Run(() =>
                {
                    var slot = Slot(slotIndex);
                    var info = slot.GetTokenInfo();
                    tokenLabel = info.Label.Trim();
                    detail = $"library {_entry.Name}, slot {slotIndex}, {info.ManufacturerId.Trim()} {info.Model.Trim()} serial {info.SerialNumber.Trim()}";

                    CloseSession();
                    var session = slot.OpenSession(SessionType.ReadWrite);
                    try
                    {
                        session.Login(CKU.CKU_USER, pin);
                        output.Ok($"Logged in to '{tokenLabel}' as the user.");
                    }
                    catch (Pkcs11Exception ex) when (ex.RV == CKR.CKR_USER_ALREADY_LOGGED_IN)
                    {
                        // Login state belongs to the process, not the session: Sigyll's signing provider may hold it.
                        output.Warn($"'{tokenLabel}' was already logged in by another session in Sigyll (such as signing); the PIN was not checked.");
                    }
                    catch
                    {
                        session.Dispose();
                        throw;
                    }

                    _session = session;
                    _sessionSlot = slotIndex;
                    _sessionToken = tokenLabel;
                    succeeded = true;
                }, ct);
            }
            catch (Pkcs11Exception ex) when (ex.RV is CKR.CKR_PIN_INCORRECT or CKR.CKR_PIN_LOCKED or CKR.CKR_PIN_LEN_RANGE)
            {
                output.Error($"The token refused the PIN ({ex.RV}).");
                await Task.Run(() => PinWarnings(output, slotIndex), ct);
                output.Warn("Stop and check the PIN with the token's owner before trying again: tokens lock the PIN after a few wrong tries.");
            }
            catch (Pkcs11Exception ex)
            {
                Report(output, ex);
            }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
            {
                output.Error(ex.Message);
            }

            await _audit.RecordAsync(actor, AuditActions.Pkcs11TerminalLogin,
                new AuditTarget("Pkcs11Token", null, tokenLabel ?? $"slot {slotIndex}"), detail, succeeded, ct);
            return new TerminalResult(output.Lines);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Drops a login that was waiting for a PIN.</summary>
    public void CancelLogin() => _pendingLoginSlot = null;

    public void Dispose()
    {
        CloseSession();
        _gate.Dispose();
    }

    // --- commands ---

    private static void Help(TerminalOutput output)
    {
        output.Line("Commands:");
        output.Table(
        [
            ["  libraries", "List the PKCS #11 libraries this terminal may load"],
            ["  use <name|#>", "Load a library and show what it reports"],
            ["  info", "Show the loaded library's details"],
            ["  slots", "List slots and the tokens in them"],
            ["  token <slot>", "Show a token's details and flags (slot is a number from slots, or the token label)"],
            ["  mechanisms <slot>", "List the mechanisms the token supports"],
            ["  login <slot>", "Log in as the user; asks for the PIN"],
            ["  objects [slot]", "List objects: public ones, or all once logged in. Attributes only, never key material"],
            ["  selftest [p256|p384|rsa2048|all]", "Logged in: make a temporary key, sign, verify, destroy it"],
            ["  status", "Show the library and login in use"],
            ["  logout", "Close the terminal's session"],
            ["  clear", "Clear the screen"],
        ]);
        output.Line();
        output.Line("Nothing here initializes a token, sets a PIN, or keeps a key.");
    }

    private void ListLibraries(TerminalOutput output)
    {
        var libraries = Libraries();
        if (libraries.Count == 0)
        {
            output.Warn("No libraries are configured. Set Pkcs11:LibraryPath or add Pkcs11:TerminalLibraries entries (Name and Path).");
            return;
        }
        List<string[]> rows = [["  #", "Name", "Path", ""]];
        for (var i = 0; i < libraries.Count; i++)
            rows.Add([$"  {i}", libraries[i].Name, libraries[i].Path, File.Exists(libraries[i].Path) ? "" : "(not found)"]);
        output.Table(rows);
    }

    private void Use(TerminalOutput output, string[] args)
    {
        if (args.Length != 1)
        {
            output.Error("Usage: use <name|#>. Type libraries for the list.");
            return;
        }

        var libraries = Libraries();
        var entry = int.TryParse(args[0], out var index) && index >= 0 && index < libraries.Count
            ? libraries[index]
            : libraries.FirstOrDefault(l => l.Name.Equals(args[0], StringComparison.OrdinalIgnoreCase));
        if (entry == null)
        {
            output.Error($"No configured library is called '{args[0]}'. Only libraries in configuration can be loaded; type libraries for the list.");
            return;
        }
        if (!File.Exists(entry.Path))
        {
            output.Error($"The library file is not on this server: {entry.Path}");
            return;
        }

        try
        {
            CloseSession();
            _library = TerminalLibraryCache.Get(entry.Path);
            _entry = entry;
            output.Ok($"Loaded {entry.Name}: {entry.Path}");
            LibraryInfo(output);
        }
        catch (Exception ex) when (ex is Pkcs11Exception or DllNotFoundException or BadImageFormatException or EntryPointNotFoundException or ArgumentException)
        {
            _library = null;
            _entry = null;
            output.Error($"Could not load {entry.Name}: {ex.Message}");
        }
    }

    private void LibraryInfo(TerminalOutput output)
    {
        var library = RequireLibrary();
        var info = library.GetInfo();
        output.Pairs(
        [
            ("Manufacturer", info.ManufacturerId.Trim()),
            ("Description", info.LibraryDescription.Trim()),
            ("Library version", info.LibraryVersion),
            ("Cryptoki version", info.CryptokiVersion),
        ]);
    }

    private void Slots(TerminalOutput output)
    {
        var slots = RequireLibrary().GetSlotList(SlotsType.WithOrWithoutTokenPresent);
        if (slots.Count == 0)
        {
            output.Warn("The library reports no slots. Is the token plugged in, and its reader service running?");
            return;
        }

        List<string[]> rows = [["  #", "Slot ID", "Slot", "Token"]];
        for (var i = 0; i < slots.Count; i++)
        {
            var slotInfo = slots[i].GetSlotInfo();
            var token = "(no token)";
            if (slotInfo.SlotFlags.TokenPresent)
            {
                var tokenInfo = slots[i].GetTokenInfo();
                token = tokenInfo.TokenFlags.TokenInitialized
                    ? $"'{tokenInfo.Label.Trim()}' {tokenInfo.ManufacturerId.Trim()} {tokenInfo.Model.Trim()}"
                    : $"(not initialized) {tokenInfo.ManufacturerId.Trim()} {tokenInfo.Model.Trim()}";
            }
            rows.Add([$"  {i}", slotInfo.SlotId.ToString(), slotInfo.SlotDescription.Trim(), token]);
        }
        output.Table(rows);
    }

    private void Token(TerminalOutput output, string[] args)
    {
        var (index, slot) = ResolveSlot(args, requireToken: true);
        var info = slot.GetTokenInfo();
        var flags = info.TokenFlags;
        output.Line($"Token in slot {index}:");
        output.Pairs(
        [
            ("Label", info.Label.Trim()),
            ("Manufacturer", info.ManufacturerId.Trim()),
            ("Model", info.Model.Trim()),
            ("Serial", info.SerialNumber.Trim()),
            ("Hardware version", info.HardwareVersion),
            ("Firmware version", info.FirmwareVersion),
            ("PIN length", $"{info.MinPinLen} to {Count(info.MaxPinLen)}"),
            ("Sessions", $"{Count(info.SessionCount)} open of {Count(info.MaxSessionCount)} ({Count(info.RwSessionCount)} read/write of {Count(info.MaxRwSessionCount)})"),
            ("Public memory", $"{Count(info.FreePublicMemory)} free of {Count(info.TotalPublicMemory)}"),
            ("Private memory", $"{Count(info.FreePrivateMemory)} free of {Count(info.TotalPrivateMemory)}"),
        ]);

        var set = new List<string>();
        if (flags.TokenInitialized) set.Add("token initialized");
        if (flags.UserPinInitialized) set.Add("user PIN initialized");
        if (flags.LoginRequired) set.Add("login required");
        if (flags.Rng) set.Add("random number generator");
        if (flags.WriteProtected) set.Add("write protected");
        if (flags.ProtectedAuthenticationPath) set.Add("PIN pad (protected authentication path)");
        if (flags.ClockOnToken) set.Add("clock");
        output.Pairs([("Flags", string.Join(", ", set))]);
        PinWarnings(output, slot);
        if (IsSoftHsm(info))
            output.Warn("This is SoftHSM: a software token, never recorded as hardware-protected.");
    }

    private void Mechanisms(TerminalOutput output, string[] args)
    {
        var (index, slot) = ResolveSlot(args, requireToken: true);
        var mechanisms = slot.GetMechanismList();
        output.Line($"{mechanisms.Count} mechanisms on slot {index}:");
        List<string[]> rows = [["  Mechanism", "Key sizes", "Can"]];
        foreach (var mechanism in mechanisms.OrderBy(m => MechanismName(m), StringComparer.Ordinal))
        {
            string sizes, can;
            try
            {
                var info = slot.GetMechanismInfo(mechanism);
                sizes = info.MinKeySize == 0 && info.MaxKeySize == 0 ? "" : $"{info.MinKeySize}-{info.MaxKeySize}";
                var f = info.MechanismFlags;
                can = string.Join(" ", new[]
                {
                    f.Hw ? "hw" : null, f.GenerateKeyPair ? "keypair" : null, f.Generate ? "generate" : null,
                    f.Sign ? "sign" : null, f.Verify ? "verify" : null, f.Encrypt ? "encrypt" : null,
                    f.Decrypt ? "decrypt" : null, f.Digest ? "digest" : null, f.Wrap ? "wrap" : null,
                    f.Unwrap ? "unwrap" : null, f.Derive ? "derive" : null,
                }.Where(s => s != null));
            }
            catch (Pkcs11Exception ex)
            {
                sizes = "";
                can = $"({ex.RV})";
            }
            rows.Add([$"  {MechanismName(mechanism)}", sizes, can]);
        }
        output.Table(rows);
    }

    private void Objects(TerminalOutput output, string[] args)
    {
        ISession session;
        var temporary = false;
        if (_session != null && (args.Length == 0 || SlotIndex(args) == _sessionSlot))
        {
            session = _session;
            output.Line($"Objects on '{_sessionToken}' (logged in: public and private):");
        }
        else
        {
            var (index, slot) = ResolveSlot(args, requireToken: true);
            session = slot.OpenSession(SessionType.ReadOnly);
            temporary = true;
            output.Line(IsLoggedIn(session)
                ? $"Objects on slot {index} (Sigyll is already logged in to this token, so private ones show too):"
                : $"Public objects on slot {index} (log in to see private ones too):");
        }

        try
        {
            var handles = session.FindAllObjects([]);
            if (handles.Count == 0)
            {
                output.Line("  (none)");
                return;
            }
            var number = 0;
            foreach (var handle in handles)
                DescribeObject(output, session, handle, ++number);
        }
        finally
        {
            if (temporary)
                session.Dispose();
        }
    }

    private static readonly CKA[] DescribedAttributes =
    [
        // CKA_MODULUS is public; it is read only to size a private RSA key, which has no CKA_MODULUS_BITS.
        CKA.CKA_CLASS, CKA.CKA_LABEL, CKA.CKA_ID, CKA.CKA_KEY_TYPE, CKA.CKA_MODULUS_BITS, CKA.CKA_MODULUS, CKA.CKA_EC_PARAMS,
        CKA.CKA_VALUE_LEN, CKA.CKA_TOKEN, CKA.CKA_PRIVATE, CKA.CKA_SENSITIVE, CKA.CKA_EXTRACTABLE, CKA.CKA_LOCAL,
        CKA.CKA_NEVER_EXTRACTABLE, CKA.CKA_SIGN, CKA.CKA_DECRYPT, CKA.CKA_UNWRAP,
    ];

    private static void DescribeObject(TerminalOutput output, ISession session, IObjectHandle handle, int number)
    {
        var values = ReadAttributes(session, handle, DescribedAttributes);
        var objectClass = values.TryGetValue(CKA.CKA_CLASS, out var c) ? (CKO)c.GetValueAsUlong() : (CKO?)null;
        var label = values.TryGetValue(CKA.CKA_LABEL, out var l) ? l.GetValueAsString() : null;
        var id = values.TryGetValue(CKA.CKA_ID, out var i) ? Convert.ToHexString(i.GetValueAsByteArray() ?? []) : "";

        var what = objectClass switch
        {
            CKO.CKO_PRIVATE_KEY => "private key",
            CKO.CKO_PUBLIC_KEY => "public key",
            CKO.CKO_SECRET_KEY => "secret key",
            CKO.CKO_CERTIFICATE => "certificate",
            CKO.CKO_DATA => "data",
            null => "object",
            _ => objectClass.ToString()!.Replace("CKO_", "").ToLowerInvariant(),
        };
        var keyType = KeyDescription(values);
        output.Line($"  #{number} {what}{(keyType == null ? "" : "  " + keyType)}  label \"{label ?? ""}\"{(id.Length == 0 ? "" : "  id " + Shorten(id))}");

        var flags = new List<string>();
        void Flag(CKA attribute, string whenTrue, string? whenFalse = null)
        {
            if (!values.TryGetValue(attribute, out var value))
                return;
            var text = value.GetValueAsBool() ? whenTrue : whenFalse;
            if (text != null)
                flags.Add(text);
        }
        Flag(CKA.CKA_TOKEN, "token", "session");
        Flag(CKA.CKA_PRIVATE, "private");
        if (objectClass is CKO.CKO_PRIVATE_KEY or CKO.CKO_SECRET_KEY)
        {
            Flag(CKA.CKA_SENSITIVE, "sensitive", "NOT sensitive");
            Flag(CKA.CKA_EXTRACTABLE, "EXTRACTABLE", "not extractable");
            Flag(CKA.CKA_NEVER_EXTRACTABLE, "never extractable");
            Flag(CKA.CKA_LOCAL, "generated on token", "imported");
            Flag(CKA.CKA_SIGN, "sign");
            Flag(CKA.CKA_DECRYPT, "decrypt");
            Flag(CKA.CKA_UNWRAP, "unwrap");
        }
        if (flags.Count > 0)
            output.Line($"      {string.Join(", ", flags)}");

        if (objectClass == CKO.CKO_CERTIFICATE)
            DescribeCertificate(output, session, handle);
    }

    /// <summary>A certificate's value is public, so its subject and dates are shown. No other object's value is read.</summary>
    private static void DescribeCertificate(TerminalOutput output, ISession session, IObjectHandle handle)
    {
        var values = ReadAttributes(session, handle, [CKA.CKA_VALUE]);
        if (!values.TryGetValue(CKA.CKA_VALUE, out var value))
            return;
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(value.GetValueAsByteArray());
            output.Line($"      {certificate.Subject}, valid {certificate.NotBefore:yyyy-MM-dd} to {certificate.NotAfter:yyyy-MM-dd}");
        }
        catch (CryptographicException)
        {
            output.Line("      (not an X.509 certificate Sigyll can read)");
        }
    }

    private static Dictionary<CKA, IObjectAttribute> ReadAttributes(ISession session, IObjectHandle handle, CKA[] attributes)
    {
        var result = new Dictionary<CKA, IObjectAttribute>();
        try
        {
            var values = session.GetAttributeValue(handle, attributes.ToList());
            for (var n = 0; n < attributes.Length; n++)
                if (!values[n].CannotBeRead)
                    result[attributes[n]] = values[n];
        }
        catch (Pkcs11Exception)
        {
            // Some tokens refuse the whole request when one attribute doesn't apply; ask one at a time instead.
            foreach (var attribute in attributes)
            {
                try
                {
                    var value = session.GetAttributeValue(handle, [attribute])[0];
                    if (!value.CannotBeRead)
                        result[attribute] = value;
                }
                catch (Pkcs11Exception) { }
            }
        }
        return result;
    }

    private static string? KeyDescription(Dictionary<CKA, IObjectAttribute> values)
    {
        if (!values.TryGetValue(CKA.CKA_KEY_TYPE, out var keyTypeValue))
            return null;
        var keyType = (CKK)keyTypeValue.GetValueAsUlong();
        switch (keyType)
        {
            case CKK.CKK_RSA:
                if (values.TryGetValue(CKA.CKA_MODULUS_BITS, out var bits))
                    return $"RSA {bits.GetValueAsUlong()}";
                return values.TryGetValue(CKA.CKA_MODULUS, out var modulus) && modulus.GetValueAsByteArray() is { Length: > 0 } m
                    ? $"RSA {RsaBits(m)}"
                    : "RSA";
            case CKK.CKK_EC:
                return values.TryGetValue(CKA.CKA_EC_PARAMS, out var ecParams) ? $"EC {CurveName(ecParams.GetValueAsByteArray())}" : "EC";
            default:
                var name = keyType.ToString().Replace("CKK_", "");
                return values.TryGetValue(CKA.CKA_VALUE_LEN, out var length) ? $"{name} {length.GetValueAsUlong() * 8}" : name;
        }
    }

    private void Status(TerminalOutput output)
    {
        output.Pairs(
        [
            ("Library", _entry == null ? "(none; type use <name>)" : $"{_entry.Name} ({_entry.Path})"),
            ("Logged in", _sessionToken == null ? "no" : $"'{_sessionToken}' in slot {_sessionSlot}"),
        ]);
    }

    private void Logout(TerminalOutput output)
    {
        if (_session == null)
        {
            output.Line("Not logged in.");
            return;
        }
        var token = _sessionToken;
        CloseSession();
        // C_Logout is not called: login state is shared by the whole process, so it would log out Sigyll's signing
        // session too. Closing the last session of a token ends the login.
        output.Ok($"Closed the session on '{token}'.");
    }

    private sealed record LoginStart(string? PinPrompt, string? SharedDetail);

    /// <summary>
    /// Asks for the PIN, unless this process is already logged in to the token. PKCS #11 login belongs to the whole
    /// process, not one session: once Sigyll's signing (or another terminal) has logged in, every session on that
    /// token is logged in, and the token would accept any PIN without checking it. Then the terminal says so and
    /// shares the login instead of asking for a PIN it can't check.
    /// </summary>
    private LoginStart? BeginLogin(TerminalOutput output, string[] args)
    {
        var (index, slot) = ResolveSlot(args, requireToken: true);
        var info = slot.GetTokenInfo();
        if (!info.TokenFlags.TokenInitialized || !info.TokenFlags.UserPinInitialized)
        {
            output.Error($"The token in slot {index} has no user PIN yet. Initializing it is its owner's job, with the vendor's tools; this terminal doesn't do it.");
            return null;
        }
        if (info.TokenFlags.UserPinLocked)
        {
            output.Error("The token's user PIN is locked. Only its owner can unlock it, with the SO PIN.");
            return null;
        }
        CloseSession();
        var session = slot.OpenSession(SessionType.ReadWrite);
        if (IsLoggedIn(session))
        {
            _session = session;
            _sessionSlot = index;
            _sessionToken = info.Label.Trim();
            output.Warn($"Sigyll is already logged in to '{_sessionToken}' (its signing, or another Admin's terminal), so this terminal shares that login. No PIN was asked for or checked.");
            return new LoginStart(null,
                $"library {_entry!.Name}, slot {index}, {info.ManufacturerId.Trim()} {info.Model.Trim()} serial {info.SerialNumber.Trim()}, shared the process's existing login");
        }
        session.Dispose();

        PinWarnings(output, slot);
        _pendingLoginSlot = index;
        return new LoginStart($"User PIN for '{info.Label.Trim()}'", null);
    }

    private static bool IsLoggedIn(ISession session) =>
        session.GetSessionInfo().State is CKS.CKS_RO_USER_FUNCTIONS or CKS.CKS_RW_USER_FUNCTIONS;

    // --- self-test ---

    private async Task SelfTestAsync(TerminalOutput output, OperatorIdentity actor, string[] args, CancellationToken ct)
    {
        if (_session == null || _entry == null)
        {
            output.Error("Log in first: login <slot>.");
            return;
        }

        var choice = args.Length == 0 ? "p256" : args[0].ToLowerInvariant();
        string[] kinds = choice switch
        {
            "all" => ["p256", "p384", "rsa2048"],
            "p256" or "p384" or "rsa2048" => [choice],
            _ => [],
        };
        if (kinds.Length == 0)
        {
            output.Error("Usage: selftest [p256|p384|rsa2048|all]");
            return;
        }

        foreach (var kind in kinds)
        {
            var passed = false;
            string detail;
            try
            {
                var session = _session;
                detail = await Task.Run(() => SelfTest(output, session, kind), ct);
                passed = true;
            }
            catch (Pkcs11Exception ex)
            {
                Report(output, ex);
                detail = $"{kind}: {ex.RV} from {ex.Method}";
            }
            catch (Exception ex) when (ex is CryptographicException or InvalidOperationException)
            {
                output.Error(ex.Message);
                detail = $"{kind}: {ex.Message}";
            }

            await _audit.RecordAsync(actor, AuditActions.Pkcs11SelfTest,
                new AuditTarget("Pkcs11Token", null, _sessionToken), $"library {_entry.Name}, {detail}", passed, ct);
            if (!passed)
                break;
        }
    }

    /// <summary>
    /// Makes a key pair, checks the private half's protection, signs, verifies the signature here with the public
    /// half, and destroys both halves whatever happens. A session object is tried first, so nothing outlives the
    /// session even if Sigyll stops part-way; tokens that only make token objects get one, destroyed at the end.
    /// </summary>
    internal static string SelfTest(TerminalOutput output, ISession session, string kind)
    {
        var isEc = kind != "rsa2048";
        var hash = kind == "p384" ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
        var label = SelfTestLabelPrefix + Guid.NewGuid().ToString("N")[..12];
        output.Line($"Self-test {Describe(kind)} with temporary key '{label}':");

        IObjectHandle? publicKey = null, privateKey = null;
        var watch = Stopwatch.StartNew();
        try
        {
            string where;
            try
            {
                (publicKey, privateKey) = Generate(session, kind, label, tokenObject: false);
                where = "session object";
            }
            catch (Pkcs11Exception ex) when (ex.RV is CKR.CKR_TEMPLATE_INCONSISTENT or CKR.CKR_ATTRIBUTE_VALUE_INVALID
                or CKR.CKR_FUNCTION_FAILED or CKR.CKR_GENERAL_ERROR or CKR.CKR_TEMPLATE_INCOMPLETE)
            {
                output.Line($"  The token would not make a session key ({ex.RV}); making a token key instead.");
                (publicKey, privateKey) = Generate(session, kind, label, tokenObject: true);
                where = "token object, destroyed at the end";
            }
            output.Ok($"  generated on the token ({where}) in {watch.ElapsedMilliseconds} ms");

            var flags = ReadAttributes(session, privateKey, [CKA.CKA_SENSITIVE, CKA.CKA_EXTRACTABLE, CKA.CKA_LOCAL, CKA.CKA_NEVER_EXTRACTABLE]);
            bool Is(CKA attribute) => flags.TryGetValue(attribute, out var v) && v.GetValueAsBool();
            var heldOnToken = Is(CKA.CKA_SENSITIVE) && !Is(CKA.CKA_EXTRACTABLE) && Is(CKA.CKA_LOCAL) && Is(CKA.CKA_NEVER_EXTRACTABLE);
            if (heldOnToken)
                output.Ok("  private key is sensitive, never extractable, and was generated on the token");
            else
                output.Warn($"  private key protection: sensitive={Is(CKA.CKA_SENSITIVE)} extractable={Is(CKA.CKA_EXTRACTABLE)} local={Is(CKA.CKA_LOCAL)} neverExtractable={Is(CKA.CKA_NEVER_EXTRACTABLE)}");

            var data = System.Text.Encoding.UTF8.GetBytes($"Sigyll PKCS #11 self-test {DateTime.UtcNow:O}");
            watch.Restart();
            var mechanisms = session.Factories.MechanismFactory;
            byte[] signature;
            if (isEc)
            {
                var digest = hash == HashAlgorithmName.SHA384 ? SHA384.HashData(data) : SHA256.HashData(data);
                signature = session.Sign(mechanisms.Create(CKM.CKM_ECDSA), privateKey, digest);
            }
            else
            {
                signature = session.Sign(mechanisms.Create(CKM.CKM_SHA256_RSA_PKCS), privateKey, data);
            }
            output.Ok($"  signed {data.Length} bytes on the token in {watch.ElapsedMilliseconds} ms ({signature.Length}-byte signature)");

            bool verified;
            if (isEc)
            {
                var values = session.GetAttributeValue(publicKey, [CKA.CKA_EC_PARAMS, CKA.CKA_EC_POINT]);
                using var ec = Pkcs11SigningProvider.ImportEcPublicKey(values[0].GetValueAsByteArray(), values[1].GetValueAsByteArray());
                verified = ec.VerifyData(data, signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            else
            {
                var values = session.GetAttributeValue(publicKey, [CKA.CKA_MODULUS, CKA.CKA_PUBLIC_EXPONENT]);
                using var rsa = RSA.Create();
                rsa.ImportParameters(new RSAParameters { Modulus = values[0].GetValueAsByteArray(), Exponent = values[1].GetValueAsByteArray() });
                verified = rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pkcs1);
            }
            if (!verified)
                throw new CryptographicException("  The signature did not verify with the key's public half.");
            output.Ok("  signature verified in Sigyll with the public key");
            return $"{kind}: passed{(heldOnToken ? "" : ", key not fully protected")}";
        }
        finally
        {
            var destroyed = 0;
            foreach (var handle in new[] { privateKey, publicKey })
            {
                if (handle == null)
                    continue;
                try
                {
                    session.DestroyObject(handle);
                    destroyed++;
                }
                catch (Pkcs11Exception ex)
                {
                    output.Warn($"  could not destroy part of '{label}' ({ex.RV}); look for it with objects");
                }
            }
            if (destroyed > 0)
                output.Line($"  destroyed the temporary key ({destroyed} objects)");
        }
    }

    private static (IObjectHandle Public, IObjectHandle Private) Generate(ISession session, string kind, string label, bool tokenObject)
    {
        var attrs = session.Factories.ObjectAttributeFactory;
        var id = System.Text.Encoding.ASCII.GetBytes(label);
        var publicTemplate = new List<IObjectAttribute>
        {
            attrs.Create(CKA.CKA_TOKEN, tokenObject),
            attrs.Create(CKA.CKA_PRIVATE, false),
            attrs.Create(CKA.CKA_LABEL, label),
            attrs.Create(CKA.CKA_ID, id),
            attrs.Create(CKA.CKA_VERIFY, true),
        };
        var privateTemplate = new List<IObjectAttribute>
        {
            attrs.Create(CKA.CKA_TOKEN, tokenObject),
            attrs.Create(CKA.CKA_PRIVATE, true),
            attrs.Create(CKA.CKA_LABEL, label),
            attrs.Create(CKA.CKA_ID, id),
            attrs.Create(CKA.CKA_SENSITIVE, true),
            attrs.Create(CKA.CKA_EXTRACTABLE, false),
            attrs.Create(CKA.CKA_SIGN, true),
        };

        CKM mechanism;
        if (kind == "rsa2048")
        {
            mechanism = CKM.CKM_RSA_PKCS_KEY_PAIR_GEN;
            publicTemplate.Add(attrs.Create(CKA.CKA_MODULUS_BITS, 2048UL));
            publicTemplate.Add(attrs.Create(CKA.CKA_PUBLIC_EXPONENT, new byte[] { 0x01, 0x00, 0x01 }));
        }
        else
        {
            mechanism = CKM.CKM_EC_KEY_PAIR_GEN;
            publicTemplate.Add(attrs.Create(CKA.CKA_EC_PARAMS, Pkcs11SigningProvider.EncodeCurveOid(kind == "p384" ? "nistP384" : "nistP256")));
        }

        session.GenerateKeyPair(session.Factories.MechanismFactory.Create(mechanism), publicTemplate, privateTemplate,
            out var publicKey, out var privateKey);
        return (publicKey, privateKey);
    }

    private static string Describe(string kind) => kind switch
    {
        "p256" => "ECDSA P-256",
        "p384" => "ECDSA P-384",
        _ => "RSA 2048",
    };

    // --- helpers ---

    private IReadOnlyList<Pkcs11LibraryEntry> Libraries()
    {
        var list = new List<Pkcs11LibraryEntry>();
        if (!string.IsNullOrWhiteSpace(_options.LibraryPath))
            list.Add(new Pkcs11LibraryEntry { Name = SigningLibraryName, Path = _options.LibraryPath });
        foreach (var entry in _options.TerminalLibraries)
        {
            if (string.IsNullOrWhiteSpace(entry.Name) || string.IsNullOrWhiteSpace(entry.Path))
                continue;
            if (list.Any(l => l.Name.Equals(entry.Name, StringComparison.OrdinalIgnoreCase)))
                continue;
            list.Add(entry);
        }
        return list;
    }

    private IPkcs11Library RequireLibrary() =>
        _library ?? throw new InvalidOperationException("No library is loaded. Type libraries, then use <name>.");

    private ISlot Slot(int index)
    {
        var slots = RequireLibrary().GetSlotList(SlotsType.WithOrWithoutTokenPresent);
        if (index < 0 || index >= slots.Count)
            throw new InvalidOperationException($"There is no slot {index}. Type slots for the list.");
        return slots[index];
    }

    private int SlotIndex(string[] args)
    {
        if (args.Length == 0)
            throw new InvalidOperationException("Name a slot: its number from slots, or its token label.");
        if (int.TryParse(args[0], out var index))
            return index;

        var slots = RequireLibrary().GetSlotList(SlotsType.WithOrWithoutTokenPresent);
        var label = string.Join(" ", args);
        for (var i = 0; i < slots.Count; i++)
            if (slots[i].GetSlotInfo().SlotFlags.TokenPresent && slots[i].GetTokenInfo().Label.Trim() == label)
                return i;
        throw new InvalidOperationException($"No token is labelled '{label}'. Type slots for the list.");
    }

    private (int Index, ISlot Slot) ResolveSlot(string[] args, bool requireToken)
    {
        var index = SlotIndex(args);
        var slot = Slot(index);
        if (requireToken && !slot.GetSlotInfo().SlotFlags.TokenPresent)
            throw new InvalidOperationException($"Slot {index} has no token in it.");
        return (index, slot);
    }

    private void PinWarnings(TerminalOutput output, int slotIndex)
    {
        try
        {
            PinWarnings(output, Slot(slotIndex));
        }
        catch (Exception ex) when (ex is Pkcs11Exception or InvalidOperationException) { }
    }

    private static void PinWarnings(TerminalOutput output, ISlot slot)
    {
        var flags = slot.GetTokenInfo().TokenFlags;
        if (flags.UserPinLocked) output.Error("The user PIN is locked.");
        else if (flags.UserPinFinalTry) output.Error("One more wrong user PIN will lock the token.");
        else if (flags.UserPinCountLow) output.Warn("A wrong user PIN was entered recently; fewer tries are left.");
        if (flags.UserPinToBeChanged) output.Warn("The token asks for the user PIN to be changed (its owner's job).");
    }

    private static bool IsSoftHsm(ITokenInfo info) => Pkcs11SigningProvider.IsSoftHsm(info.ManufacturerId, info.Model);

    private static string MechanismName(CKM mechanism) =>
        Enum.IsDefined(mechanism) ? mechanism.ToString() : $"0x{(ulong)mechanism:X8}";

    internal static string CurveName(byte[]? ecParams)
    {
        if (ecParams == null)
            return "";
        try
        {
            var oid = AsnDecoder.ReadObjectIdentifier(ecParams, AsnEncodingRules.DER, out _);
            return oid switch
            {
                "1.2.840.10045.3.1.7" => "P-256",
                "1.3.132.0.34" => "P-384",
                "1.3.132.0.35" => "P-521",
                "1.3.36.3.3.2.8.1.1.7" => "brainpoolP256r1",
                "1.3.36.3.3.2.8.1.1.11" => "brainpoolP384r1",
                "1.3.36.3.3.2.8.1.1.13" => "brainpoolP512r1",
                "1.3.132.0.10" => "secp256k1",
                _ => oid,
            };
        }
        catch (AsnContentException)
        {
            return "(named by parameters)";
        }
    }

    /// <summary>Token counts use all ones for "unavailable"; CK_ULONG is 32 bits on Windows and 64 elsewhere.</summary>
    private static string Count(ulong value) => value is ulong.MaxValue or uint.MaxValue ? "n/a" : value.ToString();

    private static int RsaBits(byte[] modulus)
    {
        var start = 0;
        while (start < modulus.Length - 1 && modulus[start] == 0)
            start++;
        var bits = (modulus.Length - start) * 8;
        for (var top = modulus[start]; top < 0x80 && bits > 0; top <<= 1)
            bits--;
        return bits;
    }

    private static string Shorten(string hex) => hex.Length <= 40 ? hex : hex[..36] + "...";

    private void Run(TerminalOutput output, Action action)
    {
        try
        {
            action();
        }
        catch (Pkcs11Exception ex)
        {
            Report(output, ex);
        }
        catch (InvalidOperationException ex)
        {
            output.Error(ex.Message);
        }
    }

    private Task RunAsync(TerminalOutput output, Action action) => Task.Run(() => Run(output, action));

    private async Task<T?> RunAsync<T>(TerminalOutput output, Func<T?> action) where T : class
    {
        T? result = null;
        await Task.Run(() => Run(output, () => result = action()));
        return result;
    }

    private void Report(TerminalOutput output, Pkcs11Exception ex)
    {
        output.Error($"{ex.Method} failed: {ex.RV}");
        if (ex.RV is CKR.CKR_DEVICE_REMOVED or CKR.CKR_TOKEN_NOT_PRESENT or CKR.CKR_SESSION_HANDLE_INVALID
            or CKR.CKR_SESSION_CLOSED or CKR.CKR_DEVICE_ERROR)
        {
            CloseSession();
            output.Warn("The token went away; the terminal's session is closed. Check slots, then log in again.");
        }
        else if (TerminalLibraryCache.IsNotInitialized(ex.RV) && _entry != null)
        {
            // Something else in Sigyll (the signing provider reconnecting) finalised the library.
            TerminalLibraryCache.Forget(_entry.Path);
            CloseSession();
            _library = null;
            output.Warn($"The library was reset elsewhere in Sigyll. Type use {_entry.Name} to load it again.");
            _entry = null;
        }
    }

    private void CloseSession()
    {
        try { _session?.Dispose(); }
        catch (Pkcs11Exception) { }
        _session = null;
        _sessionToken = null;
    }
}
