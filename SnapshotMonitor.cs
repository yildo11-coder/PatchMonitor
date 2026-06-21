// SnapshotMonitor.cs — External RPM snapshot diffing
// Çok modül desteği: exe + aynı klasördeki DLL'ler
using System.Runtime.InteropServices;

namespace PatchMonitorGUI
{
    public enum PatchType
    {
        NOP, NOP_SLED, JUMP_PATCH, MULTI_BYTE, BYTE_PATCH
    }

    public class PatchEntry
    {
        public ulong     RVA;
        public ulong     VA;
        public string    Module        = "";
        public PatchType Type;
        public byte[]    ChangedBefore = [];
        public byte[]    ChangedAfter  = [];
        public byte[]    CtxBefore     = [];
        public byte[]    CtxAfter      = [];

        // ── Hook target çözümleme (v2) ─────────────────────────────────
        public bool      HasHookTarget;
        public ulong     HookTargetVA;
        public string    HookTargetModule = "";   // "engine.dll+1450" veya "Unknown Memory"
    }

    // ── Tek bir modülün izleme durumu ────────────────────────────────
    class ModuleWatch
    {
        public string  Name      = "";
        public nint    ModBase;
        public nint    TextBase;
        public int     TextSize;
        public byte[]  Snapshot  = [];   // orijinal — hiç değişmez
        public byte[]  Reported  = [];   // raporlanan state
        public byte[]  Current   = [];   // poll buffer
        public byte[]  Prev      = [];   // stable detection
    }

    // ── Modül adres aralığı (hook target çözümlemesi için) ───────────
    class ModuleRange
    {
        public string Name  = "";
        public nint   Base;
        public uint   Size;
    }

    public class SnapshotMonitor
    {
        private const int CTX             = 16;
        private const int MERGE_GAP       = 32;
        private const int STABLE_TARGET   = 6;     // 3 → 6 tur (300ms)
        private const int MIN_PATCH_BYTES = 1;     // 1 byte JCC flip'leri kaybetmemek için 1'de bırakıldı

        // Sadece .text izlensin istiyorsan true, .rdata/.idata da görmek istersen false
        private const bool TEXT_ONLY = true;

        private Thread?       _thread;
        private volatile bool _running;
        private nint          _hProcess = 0;
        private List<ModuleRange> _allModules = [];   // hook target çözümü için tüm modüller (sistem DLL'leri dahil)

        public event Action<PatchEntry>? PatchFound;
        public event Action<string>?     StatusChanged;

        // ── Başlat / Durdur ───────────────────────────────────────────
        public void Start(int pid) => Start(pid, 0);

        public void Start(int pid, nint hMainThread)
        {
            Stop();
            _running = true;
            _thread  = new Thread(() => Monitor(pid, hMainThread))
                { IsBackground = true, Name = "SnapshotMonitor" };
            _thread.Start();
        }

        public void Stop()
        {
            _running = false;
            if (_hProcess != 0) { NativeMethods.CloseHandle(_hProcess); _hProcess = 0; }
            _thread?.Join(500);
            _thread = null;
        }

        // ── Ana döngü ─────────────────────────────────────────────────
        private void Monitor(int pid, nint hMainThread)
        {
            _hProcess = NativeMethods.OpenProcess(
                NativeMethods.PROCESS_VM_READ | NativeMethods.PROCESS_QUERY_INFORMATION,
                false, pid);

            if (_hProcess == 0)
            {
                StatusChanged?.Invoke($"OpenProcess başarısız (PID:{pid}) — Yönetici olarak çalıştır!");
                return;
            }

            StatusChanged?.Invoke("Modüller taranıyor...");

            if (hMainThread != 0)
            {
                // Suspended başlatıldı: önce resume et, modüller loader tarafından
                // map edilene kadar bekle, SONRA temiz snapshot al.
                NativeMethods.ResumeThread(hMainThread);
                NativeMethods.CloseHandle(hMainThread);
                hMainThread = 0;

                StatusChanged?.Invoke("Modüller bekleniyor...");
                int waited = 0;
                while (waited < 3000)
                {
                    Thread.Sleep(30);
                    waited += 30;
                    if (BuildWatchList(pid).Count > 0) break;
                }
            }
            else
            {
                Thread.Sleep(500);
            }

            // CRT init / TLS callback / CFG / hotpatch ilk anlarda çalışabiliyor —
            // snapshot almadan önce bir tık daha bekle.
            Thread.Sleep(1000);

            // Tüm izlenecek modülleri topla
            var watches = BuildWatchList(pid);
            if (watches.Count == 0)
            {
                StatusChanged?.Invoke("İzlenecek modül bulunamadı!");
                return;
            }

            // Hook target çözümü için TÜM modüllerin (sistem DLL'leri dahil) adres aralığını al
            _allModules = BuildAllModuleRanges(pid);

            // Her modül için ilk (temiz) snapshot al
            foreach (var w in watches)
            {
                w.Snapshot = new byte[w.TextSize];
                w.Reported = new byte[w.TextSize];
                w.Current  = new byte[w.TextSize];
                w.Prev     = new byte[w.TextSize];

                if (!ReadMod(w, w.Snapshot))
                {
                    StatusChanged?.Invoke($"Snapshot alınamadı: {w.Name}");
                    continue;
                }
                Array.Copy(w.Snapshot, w.Reported, w.TextSize);
            }

            var names = string.Join(", ", watches.Select(w => w.Name));
            StatusChanged?.Invoke($"İzleniyor... [{names}]  ({watches.Count} modül)");

            // Poll döngüsü
            while (_running)
            {
                Thread.Sleep(50);

                bool anyNew = false;
                foreach (var w in watches)
                {
                    if (w.Snapshot.Length == 0) continue;
                    if (!ReadMod(w, w.Current)) continue;

                    for (int i = 0; i < w.TextSize; i++)
                        if (w.Current[i] != w.Snapshot[i] && w.Current[i] != w.Reported[i])
                        { anyNew = true; break; }

                    if (anyNew) break;
                }

                if (!anyNew) continue;

                // Stable bekle — tüm modüller için (6 tur × 50ms = 300ms stabil kalmalı)
                int stableCount = 0;
                foreach (var w in watches)
                    if (w.Current.Length > 0)
                        Array.Copy(w.Current, w.Prev, w.TextSize);

                while (stableCount < STABLE_TARGET && _running)
                {
                    Thread.Sleep(50);
                    bool changed = false;

                    foreach (var w in watches)
                    {
                        if (w.Snapshot.Length == 0) continue;
                        if (!ReadMod(w, w.Current)) continue;

                        for (int i = 0; i < w.TextSize; i++)
                            if (w.Current[i] != w.Prev[i]) { changed = true; break; }

                        if (changed) break;
                    }

                    if (!changed)
                        stableCount++;
                    else
                    {
                        stableCount = 0;
                        foreach (var w in watches)
                            if (w.Current.Length > 0)
                                Array.Copy(w.Current, w.Prev, w.TextSize);
                    }
                }

                // Tüm modülleri raporla
                foreach (var w in watches)
                    if (w.Snapshot.Length > 0 && w.Current.Length > 0)
                        FindDiffs(w);
            }

            NativeMethods.CloseHandle(_hProcess);
            _hProcess = 0;
        }

        // ── İzlenecek modül listesi (sadece ana dizin: exe + aynı klasördeki DLL'ler) ──
        private List<ModuleWatch> BuildWatchList(int pid)
        {
            var result = new List<ModuleWatch>();

            nint snap = NativeMethods.CreateToolhelp32Snapshot(
                NativeMethods.TH32CS_SNAPMODULE | NativeMethods.TH32CS_SNAPMODULE32, pid);
            if (snap == -1) return result;

            try
            {
                var me = new NativeMethods.MODULEENTRY32
                    { dwSize = (uint)Marshal.SizeOf<NativeMethods.MODULEENTRY32>() };

                if (!NativeMethods.Module32First(snap, ref me)) return result;

                string exePath = me.szExePath;
                string exeDir  = Path.GetDirectoryName(exePath) ?? "";

                do
                {
                    string modPath = me.szExePath;
                    string modDir  = Path.GetDirectoryName(modPath) ?? "";

                    // Sadece ana EXE'nin bulunduğu klasördeki modülleri izle.
                    // NOT: artık belirli bir DLL adı (örn. "version.dll") hariç tutulmuyor —
                    // patch'i yapan DLL'in adı ne olursa olsun (version.dll, hid.dll, vs.)
                    // ana dizindeki TÜM modüller izlenir.
                    if (!modDir.Equals(exeDir, StringComparison.OrdinalIgnoreCase)) continue;

                    var sections = BuildWatches(me.modBaseAddr, me.szModule);
                    result.AddRange(sections);

                } while (NativeMethods.Module32Next(snap, ref me));
            }
            finally { NativeMethods.CloseHandle(snap); }

            return result;
        }

        // Hook target'ın hangi modülde olduğunu bulmak için TÜM modülleri (System32 dahil) topla
        private List<ModuleRange> BuildAllModuleRanges(int pid)
        {
            var result = new List<ModuleRange>();

            nint snap = NativeMethods.CreateToolhelp32Snapshot(
                NativeMethods.TH32CS_SNAPMODULE | NativeMethods.TH32CS_SNAPMODULE32, pid);
            if (snap == -1) return result;

            try
            {
                var me = new NativeMethods.MODULEENTRY32
                    { dwSize = (uint)Marshal.SizeOf<NativeMethods.MODULEENTRY32>() };

                if (!NativeMethods.Module32First(snap, ref me)) return result;

                do
                {
                    result.Add(new ModuleRange
                    {
                        Name = me.szModule,
                        Base = me.modBaseAddr,
                        Size = me.modBaseSize
                    });
                } while (NativeMethods.Module32Next(snap, ref me));
            }
            finally { NativeMethods.CloseHandle(snap); }

            return result;
        }

        // Bir modül için izlenecek section'ları döndür
        private List<ModuleWatch> BuildWatches(nint modBase, string name)
        {
            var result = new List<ModuleWatch>();

            byte[] header = new byte[0x1000];
            if (!NativeMethods.ReadProcessMemory(_hProcess, modBase, header, header.Length, out _))
                return result;

            int e_lfanew = BitConverter.ToInt32(header, 0x3C);
            if (e_lfanew + 0x100 > header.Length) return result;
            if (BitConverter.ToInt32(header, e_lfanew) != 0x00004550) return result;

            int numSections = BitConverter.ToInt16(header, e_lfanew + 6);
            int optHeaderSz = BitConverter.ToInt16(header, e_lfanew + 20);
            int secStart    = e_lfanew + 24 + optHeaderSz;

            for (int s = 0; s < numSections; s++)
            {
                int off = secStart + s * 40;
                if (off + 40 > header.Length) break;

                string secName  = System.Text.Encoding.ASCII.GetString(header, off, 8).TrimEnd('\0');
                uint   rva      = BitConverter.ToUInt32(header, off + 12);
                uint   vsz      = BitConverter.ToUInt32(header, off + 16);
                uint   rawSize  = BitConverter.ToUInt32(header, off + 16); // SizeOfRawData aynı offsette farklı PE'lerde değişebilir, güvenli taraf: vsz kullan
                uint   chars    = BitConverter.ToUInt32(header, off + 36);

                bool isExec  = (chars & 0x20000000) != 0;
                bool isRead  = (chars & 0x40000000) != 0;
                bool isWrite = (chars & 0x80000000) != 0;

                bool isTextSection  = isExec && isRead && !isWrite;
                bool isRdataSection = !isExec && isRead && !isWrite &&
                                      (secName == ".rdata" || secName == ".idata");

                // TEXT_ONLY=true ise .rdata/.idata false-positive kaynağı olduğundan izlenmez.
                bool shouldWatch = isTextSection || (!TEXT_ONLY && isRdataSection);

                if (shouldWatch && vsz > 0)
                {
                    result.Add(new ModuleWatch
                    {
                        Name     = isTextSection ? name : $"{name}[{secName}]",
                        ModBase  = modBase,
                        TextBase = modBase + (nint)rva,
                        TextSize = (int)vsz
                    });
                }
            }
            return result;
        }

        // ── Diff bul ve raporla ───────────────────────────────────────
        private void FindDiffs(ModuleWatch w)
        {
            var raw = new List<(int start, int end)>();
            int i = 0;
            while (i < w.TextSize)
            {
                if (w.Snapshot[i] != w.Current[i] && w.Reported[i] != w.Current[i])
                {
                    int start = i;
                    while (i < w.TextSize &&
                           w.Snapshot[i] != w.Current[i] &&
                           w.Reported[i] != w.Current[i] &&
                           i - start < 65536)
                        i++;
                    raw.Add((start, i));
                }
                else i++;
            }

            if (raw.Count == 0) return;

            // Merge
            var merged = new List<(int start, int end)>();
            var cur = raw[0];
            for (int j = 1; j < raw.Count; j++)
            {
                int gap = raw[j].start - cur.end;
                if (gap >= 0 && gap <= MERGE_GAP && cur.end - cur.start < 65536)
                    cur = (cur.start, raw[j].end);
                else { merged.Add(cur); cur = raw[j]; }
            }
            merged.Add(cur);

            foreach (var (start, end) in merged)
            {
                int len = end - start;
                if (len < MIN_PATCH_BYTES) continue;   // çok küçük gürültüyü ele

                int ctxEnd = Math.Min(w.TextSize, start + Math.Max(CTX, len));

                ulong rva = (ulong)start + ((ulong)w.TextBase - (ulong)w.ModBase);
                ulong va  = (ulong)w.TextBase + (ulong)start;

                var entry = new PatchEntry
                {
                    RVA           = rva,
                    VA            = va,
                    Module        = w.Name,
                    ChangedBefore = w.Snapshot[start..end],
                    ChangedAfter  = w.Current[start..end],
                    CtxBefore     = w.Snapshot[start..ctxEnd],
                    CtxAfter      = w.Current[start..ctxEnd],
                    Type          = DetectType(w.Snapshot[start..end], w.Current[start..end])
                };

                ResolveHookTarget(entry);

                PatchFound?.Invoke(entry);
                Array.Copy(w.Current, start, w.Reported, start, len);
            }
        }

        // ── Hook target çözümleme (v2) ─────────────────────────────────
        // E9 (jmp rel32), E8 (call rel32), EB (jmp rel8) için hedef adresi hesaplar
        // ve hangi modüle ait olduğunu bulur.
        //
        // NOT: ChangedAfter yalnızca DEĞİŞEN byte'ları içerir (örn. tek byte JCC→JMP
        // flip'inde sadece "EB" — offset byte'ı "0C" değişmediği için ChangedAfter'da
        // yer almaz). Hedefi doğru hesaplamak için CtxAfter (16+ byte context) kullanılır,
        // böylece instruction'ın tamamı (opcode + offset) okunabilir.
        private void ResolveHookTarget(PatchEntry entry)
        {
            var ctx = entry.CtxAfter;
            if (ctx.Length == 0) return;

            byte op = ctx[0];
            long  rel;
            ulong opVA = entry.VA;

            if (op == 0xE9 && ctx.Length >= 5)
            {
                rel = BitConverter.ToInt32(ctx, 1);
                entry.HookTargetVA   = (ulong)((long)opVA + 5 + rel);
                entry.HasHookTarget  = true;
            }
            else if (op == 0xE8 && ctx.Length >= 5)
            {
                rel = BitConverter.ToInt32(ctx, 1);
                entry.HookTargetVA   = (ulong)((long)opVA + 5 + rel);
                entry.HasHookTarget  = true;
            }
            else if (op == 0xEB && ctx.Length >= 2)
            {
                rel = (sbyte)ctx[1];
                entry.HookTargetVA   = (ulong)((long)opVA + 2 + rel);
                entry.HasHookTarget  = true;
            }
            else
            {
                return;
            }

            entry.HookTargetModule = ResolveModuleForAddress(entry.HookTargetVA);
        }

        private string ResolveModuleForAddress(ulong va)
        {
            foreach (var m in _allModules)
            {
                ulong b = (ulong)m.Base;
                ulong e = b + m.Size;
                if (va >= b && va < e)
                {
                    ulong off = va - b;
                    return $"{m.Name}+0x{off:X}";
                }
            }
            return "Unknown Memory";
        }

        // ── Modül okuma ───────────────────────────────────────────────
        private bool ReadMod(ModuleWatch w, byte[] buf) =>
            NativeMethods.ReadProcessMemory(_hProcess, w.TextBase, buf, buf.Length, out _);

        // ── Patch tipi ────────────────────────────────────────────────
        private static PatchType DetectType(byte[] before, byte[] after)
        {
            bool allNop = after.All(b => b == 0x90);
            if (allNop && after.Length == 1) return PatchType.NOP;
            if (allNop) return PatchType.NOP_SLED;

            if (after.Length <= 6)
            {
                byte b0 = before[0], a0 = after[0];
                bool wasJump = b0 is 0x74 or 0x75 or 0x76 or 0x77 or 0x78 or 0x79
                                        or 0x7A or 0x7B or 0x7C or 0x7D or 0x7E or 0x7F
                                        or 0xE9 or 0xEB or 0xFF or 0x0F;
                bool isJump  = a0 is 0xEB or 0xE9 or 0x90;
                if (wasJump || isJump) return PatchType.JUMP_PATCH;
            }

            if (after.Length >= 5) return PatchType.MULTI_BYTE;
            return PatchType.BYTE_PATCH;
        }
    }
}
