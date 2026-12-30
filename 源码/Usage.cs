using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using System.Text;

namespace Inspector {
    // Probe local metadata only. Open with zero desired access so exclusive file
    // locks can still be attributed. No other process's handles are modified.
    internal static class LocalIO {
        internal const uint Delete=0x10000;
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFile(string path,uint access,int share,IntPtr sec,int disposition,int flags,IntPtr template);
        [StructLayout(LayoutKind.Sequential)]
        internal struct Metadata {
            internal uint Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Created,Read,Modified;
            internal uint Volume,SizeHi,SizeLo,Links,IdHi,IdLo;
            internal bool Folder { get {return (Attributes&16)!=0;} }
            internal bool Link { get {return (Attributes&1024)!=0;} }
            internal bool ReadOnly { get {return (Attributes&1)!=0;} }
            internal long Bytes { get {return Folder ? 0 : ((long)SizeHi<<32)+SizeLo;} }
            internal bool SameId(Metadata b) {
                return Volume==b.Volume && IdHi==b.IdHi && IdLo==b.IdLo &&
                    Created.Equals(b.Created) && Folder==b.Folder && !b.Link && !Link;
            }
            internal bool Same(Metadata b) {
                return SameId(b) && Modified.Equals(b.Modified) && Bytes==b.Bytes && Attributes==b.Attributes && Links==b.Links;
            }
        }
        struct IOStatus {internal IntPtr status, length;}
        [DllImport("ntdll.dll")] static extern uint NtQueryInformationFile(SafeFileHandle h,out IOStatus status,[Out]byte[] data,int len,int kind);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Metadata value);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder name,int capacity,uint flags);
        [DllImport("kernel32.dll",SetLastError=true)]
        internal static extern bool SetFileInformationByHandle(SafeFileHandle h,int kind,ref uint flags,int size);
        internal static SafeFileHandle Open(string path,uint access=0,int sharing=7) {
            return CreateFile(path,access,sharing,IntPtr.Zero,3,0x02300000,IntPtr.Zero);
        }
        internal static Metadata Meta(SafeFileHandle h) {
            Metadata m;
            if(h.IsInvalid || !GetFileInformationByHandle(h,out m)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return m;
        }
        internal static string Final(SafeFileHandle h) {
            var s=new StringBuilder(32768);
            uint size=GetFinalPathNameByHandle(h,s,s.Capacity,0);
            if(size==0 || size>=s.Capacity || !s.ToString().StartsWith(@"\\?\")) throw new IOException("无法确认实际路径");
            return s.ToString().Substring(4);
        }
        [ThreadStatic] static byte[] ids;
        internal static List<int> Owners(SafeFileHandle h) {
            if(ids==null) ids=new byte[512];
            for(;;) {
                IOStatus status;
                uint rc=NtQueryInformationFile(h,out status,ids,ids.Length,47);
                if((rc==0x80000005 || rc==0xC0000004 || rc==0xC0000023) && ids.Length<1048576) {
                    ids=new byte[ids.Length*2]; continue;
                }
                if(rc!=0 || status.length.ToInt64()<8) return null;
                int count=BitConverter.ToInt32(ids,0);
                if(count<0 || count>(ids.Length-8)/8 || (long)(count+1)*8>status.length.ToInt64()) return null;
                var result=new List<int>();
                for(int i=0;i<count;i++) {
                    long id=BitConverter.ToInt64(ids,8+i*8);
                    if(id>0 && id<=Int32.MaxValue && !result.Contains((int)id)) result.Add((int)id);
                }
                return result;
            }
        }
        internal static int Probe(string p) {
            using(var h=Open(p,Delete)) return h.IsInvalid ? Marshal.GetLastWin32Error() : 0;
        }
        // Request FILE_WRITE_DATA on an existing regular file without writing or truncating.
        // Only sharing errors count. ACL errors and the read-only attribute are not locks.
        internal static bool WriteConflict(string path) {
            using(var h=Open(path,2)) {
                int error=h.IsInvalid ? Marshal.GetLastWin32Error() : 0;
                return error==32 || error==33;
            }
        }
    }

    internal sealed class Entry {
        internal string Path;
        internal LocalIO.Metadata Data;
        internal int Error;
        internal bool Blocked {get {return Error==32 || Error==33;}}
        internal bool WriteOnlyConflict;
        internal bool Conflict {get {return Blocked || WriteOnlyConflict;}}
        internal string State {get {return Blocked?"删除或改名冲突":WriteOnlyConflict?"写入冲突":"打开中";}}
    }
    internal sealed class Holder {
        internal int Pid;
        internal long Start;
        internal string Exe, Image, Restriction;
        internal bool HasWindow;
        internal readonly List<Entry> Items=new List<Entry>();
        internal bool Blocking {get {return Items.Any(x=>x.Blocked);}}
        internal bool Conflicts {get {return Items.Any(x=>x.Conflict);}}
        internal string Name {get {return Exe+"    PID "+Pid;}}
        internal bool Same(Holder other) {
            return other!=null && Start!=0 && Start==other.Start && Pid==other.Pid && Image==other.Image;
        }
    }
    internal sealed class Scan {
        internal string PathName, Guard;
        internal long Bytes;
        internal int Files,Dirs,ReadOnly,Blocked,Denied,Missed;
        internal int WriteOnlyConflicts;
        internal int Conflicts {get {return Blocked+WriteOnlyConflicts;}}
        internal readonly List<string> Issues=new List<string>();
        internal readonly List<Entry> Entries=new List<Entry>();
        internal readonly Dictionary<int,Holder> People=new Dictionary<int,Holder>();
        internal bool CanReview {get {return Guard==null && Entries.Count>0 && Missed==0 && Denied==0;}}
        internal bool Ready {get {return CanReview && Blocked==0;}}
        internal string Totals {get {return Files+" 个文件  ·  "+Dirs+" 个文件夹  ·  "+Format(Bytes);}}
        internal static string Format(long n) {
            string[] units={"B","KB","MB","GB","TB","PB"};
            double v=n; int i=0;
            while(v>=1024 && i<units.Length-1) {v/=1024;i++;}
            return v.ToString("0.##")+" "+units[i];
        }
        internal string Relative(string path) {
            return String.Equals(path,PathName,StringComparison.OrdinalIgnoreCase) ?
                Path.GetFileName(path) : path.Substring(PathName.Length+1);
        }
        internal void Issue(string description,string path,bool missed) {
            if(missed) Missed++;
            if(Issues.Count<24) Issues.Add(description+"    "+path);
        }
        internal void RequireSame(Scan next) {
            if(!Ready || !next.Ready || !String.Equals(PathName,next.PathName,StringComparison.Ordinal) ||
                Entries.Count!=next.Entries.Count) throw new IOException("内容、权限或占用状态已变化，请重新检测。");
            foreach(var pair in next.People) {
                Holder old;
                if(!People.TryGetValue(pair.Key,out old) || !old.Same(pair.Value))
                    throw new IOException("出现新的打开进程，请重新检测。");
                var known=new HashSet<string>(old.Items.Select(x=>x.Path),StringComparer.Ordinal);
                if(pair.Value.Items.Any(x=>!known.Contains(x.Path))) throw new IOException("进程打开的文件已变化，请重新检测。");
            }
            var index=next.Entries.ToDictionary(x=>x.Path,StringComparer.Ordinal);
            foreach(var e in Entries) {
                Entry now;
                if(!index.TryGetValue(e.Path,out now) || !e.Data.Same(now.Data))
                    throw new IOException("检测后内容已变化，已停止。请重新检测。\n"+e.Path);
            }
        }
    }
    internal static class Usage {
        static readonly StringComparison Cmp=StringComparison.OrdinalIgnoreCase;
        static bool Within(string path,string prefix) {
            return !String.IsNullOrEmpty(prefix) && (path.Equals(prefix,Cmp) || path.StartsWith(prefix.TrimEnd('\\')+"\\",Cmp));
        }
        internal static string Normalize(string input) {
            string p=(input??"").Trim().Trim('"').Replace('/','\\');
            if(p.Length<3 || p[1]!=':' || p[2]!='\\' || !Char.IsLetter(p[0]) || p.IndexOf(':',2)>=0 ||
                p.IndexOfAny(new[]{'*','?','\0'})>=0) throw new IOException("请指定一个本地文件或文件夹的完整路径。");
            foreach(string part in p.Substring(3).Split('\\')) {
                if(part.EndsWith(".") || part.EndsWith(" ")) throw new IOException("路径含有不明确的名称，请从资源管理器拖入。");
            }
            p=Path.GetFullPath(p).TrimEnd('\\');
            if(p.Length<4) throw new IOException("请指定具体子目录，不能选择整个磁盘。");
            var drive=new DriveInfo(p.Substring(0,3));
            if(drive.DriveType!=DriveType.Fixed && drive.DriveType!=DriveType.Removable)
                throw new IOException("仅支持本地磁盘和可移动磁盘。");
            for(string q=p;q!=null && q.Length>3;q=Path.GetDirectoryName(q)) {
                if((File.GetAttributes(q)&FileAttributes.ReparsePoint)!=0)
                    throw new IOException("路径含符号链接、联接或云占位符，未跟随。请选实际路径。");
            }
            using(var h=LocalIO.Open(p)) {
                var m=LocalIO.Meta(h);
                if(m.Link || !String.Equals(p,LocalIO.Final(h),Cmp)) throw new IOException("路径与磁盘实际位置不符，请选择完整的原始路径。");
            }
            return p;
        }
        internal static string Protect(string p) {
            string root=Path.GetPathRoot(p);
            foreach(string folder in new[]{"Windows","Program Files","Program Files (x86)","ProgramData","System Volume Information","$Recycle.Bin","Recovery","Boot","EFI","WindowsApps"})
                if(Within(p,root+folder)) return "系统或程序目录仅支持查看";
            foreach(string key in new[]{"WINDIR","ProgramFiles","ProgramFiles(x86)","ProgramW6432","ProgramData"})
                if(Within(p,Environment.GetEnvironmentVariable(key))) return "系统或程序目录仅支持查看";
            if(Within(typeof(Usage).Assembly.Location,p)) return "不能删除本工具或其所在目录";
            string home=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if(Within(home,p) || p.Equals(root+"Users",Cmp) ||
                p.Equals(home+@"\Downloads",Cmp) || p.Equals(home+@"\AppData",Cmp) ||
                p.Equals(Path.GetTempPath().TrimEnd('\\'),Cmp)) return "用户或公共目录根路径仅支持查看";
            foreach(Environment.SpecialFolder key in Enum.GetValues(typeof(Environment.SpecialFolder))) {
                var special=Environment.GetFolderPath(key);
                if(special.Length>3 && Within(special,p)) return "此位置包含系统或用户专用目录，仅支持查看";
            }
            return null;
        }
        internal static Scan Inspect(string input,CancellationToken token,Action<int> progress=null) {
            token.ThrowIfCancellationRequested();
            string root=Normalize(input);
            var s=new Scan {PathName=root,Guard=Protect(root)};
            var pending=new Stack<string>();pending.Push(root);
            var timer=Stopwatch.StartNew();
            while(pending.Count>0) {
                token.ThrowIfCancellationRequested();
                string p=pending.Pop();
                if(s.Entries.Count+s.Missed>=50000) {s.Issue("达到 5 万项上限，请缩小范围",root,true);break;}
                try {
                    var e=new Entry {Path=p};
                    List<int> ids;
                    using(var h=LocalIO.Open(p)) {
                        e.Data=LocalIO.Meta(h);
                        if(e.Data.Link) {s.Issue("跳过链接或占位符",p,true);continue;}
                        if(e.Data.Volume==0 || (e.Data.IdHi==0 && e.Data.IdLo==0)) s.Guard="无法验证文件身份，仅支持查看";
                        ids=LocalIO.Owners(h);
                    }
                    if(ids==null) {s.Issue("文件系统未返回进程信息",p,true);ids=new List<int>();}
                    e.Error=LocalIO.Probe(p);
                    if(e.Blocked) {
                        s.Blocked++;
                        if(ids.Count==0) s.Issue("存在共享冲突，未查到进程",p,false);
                    } else if(e.Error!=0) {
                        s.Denied++;s.Issue("删除访问检查失败（"+e.Error+"）",p,false);
                    }
                    if(ids.Count>0 && !e.Blocked && !e.Data.Folder && !e.Data.ReadOnly && LocalIO.WriteConflict(p)) {
                        e.WriteOnlyConflict=true;s.WriteOnlyConflicts++;
                    }
                    if(e.Data.Folder) s.Dirs++; else s.Files++;
                    if(e.Data.ReadOnly) s.ReadOnly++;
                    s.Entries.Add(e);s.Bytes+=e.Data.Bytes;
                    foreach(int id in ids) {
                        Holder holder;
                        if(!s.People.TryGetValue(id,out holder)) {
                            string file=Native.ImagePath(id);
                            holder=new Holder {Pid=id,Start=Native.Started(id),Image=file,Exe=Native.Name(id,file)};
                            s.People.Add(id,holder);
                        }
                        holder.Items.Add(e);
                    }
                    if(e.Data.Folder) {
                        foreach(string item in Directory.EnumerateFileSystemEntries(p)) {
                            token.ThrowIfCancellationRequested();
                            if(pending.Count+s.Entries.Count>=50000) {s.Issue("目录项过多，已截断",p,true);break;}
                            pending.Push(item);
                        }
                    }
                } catch(OperationCanceledException) {throw;}
                  catch(Exception ex) {s.Issue("跳过 · "+ex.Message,p,true);}
                if(progress!=null && timer.ElapsedMilliseconds>150) {progress(s.Entries.Count);timer.Restart();}
            }
            return s;
        }
        internal static Scan Recheck(Scan approved) {
            if(!approved.Ready) throw new IOException("目录仍有占用、未扫描项或权限限制，已取消。");
            Scan live=Inspect(approved.PathName,CancellationToken.None);
            approved.RequireSame(live);
            return live;
        }
        internal static int RemovePermanently(Scan approved,Action<int> progress=null) {
            Scan live=Recheck(approved);
            int done=0;
            try {
                // Remove each approved object by identity, in child-first order. No wildcard or recursive path delete.
                for(int i=live.Entries.Count-1;i>=0;i--) {
                    var e=live.Entries[i];
                    using(var h=LocalIO.Open(e.Path,LocalIO.Delete,1)) {
                        var now=LocalIO.Meta(h);
                        if(!String.Equals(e.Path,LocalIO.Final(h),Cmp) ||
                            !(now.Folder ? e.Data.SameId(now) : e.Data.Same(now)))
                            throw new IOException("目标已变化，已停止");
                        uint flags=0x11; // FILE_DISPOSITION_DELETE | IGNORE_READONLY_ATTRIBUTE
                        if(!LocalIO.SetFileInformationByHandle(h,21,ref flags,4)) throw new Win32Exception(Marshal.GetLastWin32Error());
                    }
                    done++;
                    if(progress!=null && done%100==0) progress(done);
                }
                try {File.GetAttributes(live.PathName);throw new IOException("路径仍存在，可能正在等待关闭或已重新创建。");}
                catch(FileNotFoundException) {} catch(DirectoryNotFoundException) {}
            } catch(Exception ex) {
                throw new IOException("已处理 "+done+" / "+live.Entries.Count+" 项，未保证全部删除。"+ex.Message+
                    "\n"+live.Entries[Math.Max(0,live.Entries.Count-1-done)].Path,ex);
            }
            return done;
        }
    }
}
