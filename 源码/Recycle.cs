using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace Inspector {
    // Ask the Windows Shell for a recycle operation only. There is deliberately
    // no generic DeleteItem / RemoveItem method and no destructive fallback.
    internal static class Recycle {
        [ComImport,Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IShellItem {
            [PreserveSig] int BindToHandler(IntPtr context,ref Guid handler,ref Guid iid,out ITransferSource source);
            [PreserveSig] int GetParent(out IShellItem parent);
            [PreserveSig] int GetDisplayName(uint kind,[MarshalAs(UnmanagedType.LPWStr)] out string name);
        }
        [ComImport,Guid("00ADB003-BDE9-45C6-8E29-D09F9353E108"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface ITransferSource {
            // Unused vtable entries preceding RecycleItem.
            void Advise(); void Unadvise(); void SetProperties(); void OpenItem(); void MoveItem();
            [PreserveSig] int RecycleItem(IShellItem item,IShellItem bin,uint flags,out IShellItem moved);
        }
        [DllImport("shell32.dll",ExactSpelling=true,CharSet=CharSet.Unicode)]
        static extern int SHCreateItemFromParsingName(string path,IntPtr context,ref Guid iid,out IShellItem item);
        [DllImport("shell32.dll",ExactSpelling=true)]
        static extern int SHGetKnownFolderItem(ref Guid folder,uint flags,IntPtr token,ref Guid iid,out IShellItem item);
        static readonly Guid RecycleFolder=new Guid("B7534046-3ECB-4C18-BE4E-64CD4CB7D6AC");
        static void Check(int code,string what) {
            if(code<0) throw new IOException(what+"（0x"+code.ToString("X8")+"）。");
        }
        static void Release(object obj) {if(obj!=null) Marshal.ReleaseComObject(obj);}
        internal static Task<int> MoveAsync(Scan approved) {
            var done=new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            var thread=new Thread(new ThreadStart(delegate {
                try {done.SetResult(Move(approved,RecycleFolder));}
                catch(Exception e) {done.SetException(e);}
            }));
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            return done.Task;
        }
        internal static int Move(Scan approved,Guid destination) {
            Scan live=Usage.Recheck(approved);
            string path=live.PathName;
            IShellItem source=null,folder=null,bin=null,moved=null;
            ITransferSource transfer=null;
            Guid handler=new Guid("D5E346A1-F753-4932-B403-4574800E2498");
            Guid itemId=typeof(IShellItem).GUID,sourceId=typeof(ITransferSource).GUID;
            try {
                Check(SHGetKnownFolderItem(ref destination,0,IntPtr.Zero,ref itemId,out bin),"无法使用系统回收站");
                if(destination!=RecycleFolder || bin==null) throw new IOException("无法确认系统回收站。");
                Check(SHCreateItemFromParsingName(path,IntPtr.Zero,ref itemId,out source),"无法打开原目标");
                Check(source.GetParent(out folder),"无法访问上级目录");
                Check(folder.BindToHandler(IntPtr.Zero,ref handler,ref sourceId,out transfer),"当前位置不支持移入回收站");
                string shellPath;
                Check(source.GetDisplayName(0x80058000,out shellPath),"无法核对系统目标路径");
                using(var handle=LocalIO.Open(path)) {
                    var original=LocalIO.Meta(handle);
                    if(!String.Equals(shellPath,path,StringComparison.OrdinalIgnoreCase) ||
                        !String.Equals(LocalIO.Final(handle),path,StringComparison.OrdinalIgnoreCase) ||
                        !live.Entries[0].Data.Same(original))
                        throw new IOException("目标已经变化，请重新检测。");
                    // One Shell operation on the selected root preserves the folder tree.
                    int result=transfer.RecycleItem(source,bin,0x80,out moved);
                    Check(result,"系统无法将此目标移入回收站");
                    string after;
                    if(moved==null || moved.GetDisplayName(0x80058000,out after)<0 ||
                        String.IsNullOrEmpty(after) || String.Equals(after,path,StringComparison.OrdinalIgnoreCase))
                        throw new IOException("未取得回收站中的目标，请检查原位置和回收站。");
                    using(var stored=LocalIO.Open(after)) {
                        if(stored.IsInvalid || !original.SameId(LocalIO.Meta(stored)))
                            throw new IOException("未能核对回收站中的对象身份，请检查原位置和回收站。");
                    }
                }
                if(Directory.Exists(path) || File.Exists(path))
                    throw new IOException("回收站已收到目标，但原路径仍有内容，请重新检测。");
                return live.Entries.Count;
            } finally {
                Release(moved);Release(transfer);Release(bin);Release(folder);Release(source);
            }
        }
    }
}
