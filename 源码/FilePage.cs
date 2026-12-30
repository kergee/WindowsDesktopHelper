using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using WF=System.Windows.Forms;
using Purpose=Inspector.OwnerAction.Scope;

namespace Inspector {
    internal sealed partial class InspectorApp {
        bool FilesActive { get {return Get<RadioButton>("FileMode").IsChecked==true;} }
        bool locked,reviewing,selecting;
        Purpose purpose;
        bool watching,dialogBusy;
        readonly List<CheckBox> choices=new List<CheckBox>();
        CancellationTokenSource pending;
        internal Scan Snapshot {get;private set;}
        TextBox PathBox {get {return Get<TextBox>("FilePath");}}
        TextBox Confirmation {get {return Get<TextBox>("ConfirmName");}}
        CheckBox BypassBin {get {return Get<CheckBox>("BypassBin");}}
        void FileNote(string s) {Set(Text("FileStatus"),s);}
        void InitFiles() {
            Btn("ShellMenu").Click+=delegate {ToggleMenu();};
            heartbeat.Tick+=async delegate {await WatchLocks();};
            Get<RadioButton>("FileMode").Checked+=delegate {
                HideArgs();Visible("WindowArea",false);Visible("FileArea",true);
                Visible("ShellMenu",true);MenuLabel();
                if(!locked && !reviewing) PathBox.Focus();
            };
            Get<RadioButton>("WindowMode").Checked+=delegate {
                if(reviewing) CancelReview();
                if(selecting) CloseBatch();
                Visible("ShellMenu",false);
                Visible("FileArea",false);Visible("WindowArea",true);
            };
            Form.Closing+=delegate(object sender,System.ComponentModel.CancelEventArgs e) {
                if(locked) {e.Cancel=true;FileNote("正在执行已确认的操作，完成后即可退出。");return;}
                if(pending!=null) pending.Cancel();
            };
            Form.PreviewDragOver+=delegate(object sender,DragEventArgs e) {
                if(!e.Data.GetDataPresent(DataFormats.FileDrop)) return;
                e.Effects=CanAccept() ? DragDropEffects.Copy : DragDropEffects.None;e.Handled=true;
            };
            Form.PreviewDrop+=delegate(object sender,DragEventArgs e) {
                if(!e.Data.GetDataPresent(DataFormats.FileDrop)) return;
                e.Handled=true;
                if(!CanAccept())return;
                var files=e.Data.GetData(DataFormats.FileDrop) as string[];
                if(files==null || files.Length!=1) {MessageBox.Show(Form,"请一次拖入一个文件或文件夹。","文件占用");return;}
                AcceptPath(files[0]);
            };
            Btn("BrowseFile").Click+=delegate {
                var dialog=new Microsoft.Win32.OpenFileDialog {Title="选择要检测的文件",DereferenceLinks=false,RestoreDirectory=true};
                if(dialog.ShowDialog(Form)==true) AcceptPath(dialog.FileName);
            };
            Btn("BrowseFolder").Click+=delegate {
                using(var dialog=new WF.FolderBrowserDialog {Description="选择要检测的文件夹",ShowNewFolderButton=false}) {
                    if(dialog.ShowDialog()==WF.DialogResult.OK) AcceptPath(dialog.SelectedPath);
                }
            };
            PathBox.TextChanged+=delegate {
                Visible("PathHint",PathBox.Text.Length==0);
                if(!locked && pending==null && !reviewing && !selecting) {
                    Clear("拖入文件或文件夹，查找占用进程","同时检查文件夹和所有子项。解锁会保留文件，删除需要另行确认。");
                    FileNote("检测只读取占用和文件属性，未确认前不会更改文件。");
                    Btn("Scan").Content="开始检测";
                }
            };
            PathBox.KeyDown+=async delegate(object sender,KeyEventArgs e) {
                if(e.Key==Key.Enter && CanAccept()) {e.Handled=true;await Detect();}
            };
            Btn("Scan").Click+=async delegate {
                if(pending!=null) {pending.Cancel();FileNote("正在取消检测…");}
                else if(CanAccept()) await Detect();
            };
            Btn("CopyUsage").Click+=delegate {
                if(Snapshot==null) return;
                try {Clipboard.SetText(UsageReport(Snapshot));FileNote("已复制报告，内含本地路径，转发前请检查。");}
                catch(System.Runtime.InteropServices.ExternalException) {FileNote("剪贴板忙，请重试。");}
            };
            Btn("RevealPath").Click+=delegate {
                if(Snapshot==null) return;
                try {
                    System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"explorer.exe"),
                        "/select,\""+Snapshot.PathName+"\""){UseShellExecute=false});
                } catch(Exception e) {FileNote(e.Message);}
            };
            Btn("Review").Click+=delegate {Review();};
            Btn("Batch").Click+=delegate {BeginBatch(Purpose.All);};
            Btn("Unlock").Click+=delegate {BeginBatch(Purpose.Unlock);};
            Btn("BackBatch").Click+=delegate {CloseBatch();};
            Btn("RunBatch").Click+=async delegate {await RunBatch(BatchAction.Force);};
            Btn("CloseSelected").Click+=async delegate {await RunBatch(BatchAction.Request);};
            Btn("CheckAgain").Click+=async delegate {await RunBatch(BatchAction.Recheck);};
            Get<CheckBox>("AllOwners").Click+=delegate {
                bool all=Get<CheckBox>("AllOwners").IsChecked==true;
                foreach(var b in choices) if(b.IsEnabled) b.IsChecked=all;
                UpdateBatch();
            };
            Btn("CancelReview").Click+=delegate {CancelReview();};
            BypassBin.Checked+=delegate {UpdateMode();};
            BypassBin.Unchecked+=delegate {UpdateMode();};
            Confirmation.TextChanged+=delegate {Btn("Commit").IsEnabled=Confirmed();};
            Btn("Commit").Click+=async delegate {await Commit();};
        }
        bool CanAccept() {return !closed && !locked && !reviewing && !selecting && !busy && !dragging && pending==null;}
        bool MayWatch(Scan s) {
            return s!=null && Snapshot==s && FilesActive && CanAccept() && !dialogBusy && Form.IsEnabled &&
                Form.IsVisible && Form.WindowState!=WindowState.Minimized && s.Missed==0 &&
                (s.People.Count>0 || s.Conflicts>0);
        }
        internal async Task WatchLocks() {
            var seen=Snapshot;
            if(watching || !MayWatch(seen)) return;
            watching=true;
            try {
                // Check only previously reported PIDs and a bounded set of conflicts.
                // The full rescan is read-only and cannot begin in a confirmation page.
                var changed=await Task.Run(delegate {
                    foreach(var owner in seen.People.Values.Where(h=>h.Start!=0).Take(128))
                        if(Native.Started(owner.Pid)!=owner.Start) return true;
                    foreach(var item in seen.Entries.Where(e=>e.Conflict).Take(32))
                        if(item.WriteOnlyConflict ? !LocalIO.WriteConflict(item.Path) : LocalIO.Probe(item.Path)!=item.Error) return true;
                    return false;
                });
                if(!changed || !MayWatch(seen)) return;
                // Preserve the existing result and any manual scan until the refresh
                // is complete. A user action taken in the meantime always wins.
                var refreshed=await Task.Run(delegate {
                    var scan=Usage.Inspect(seen.PathName,CancellationToken.None);
                    OwnerAction.Assess(scan,CancellationToken.None);
                    return scan;
                });
                if(!MayWatch(seen)) return;
                if(seen.Entries.Count==0 || refreshed.Entries.Count==0 ||
                    !refreshed.Entries[0].Data.SameId(seen.Entries[0].Data)) {
                    Clear("目标已变化","请确认路径后重新检测。");FileState();
                    FileNote("停止自动复检，未执行操作。");
                    return;
                }
                Display(refreshed,"检测到占用变化，已自动复检。");
            } catch(Exception) {if(MayWatch(seen)) FileNote("自动复检未完成，请按 F5 刷新。");}
            finally {watching=false;}
        }
        void FileKey(KeyEventArgs e) {
            if(e.Key==Key.Escape) {
                e.Handled=true;
                if(locked) return;
                if(pending!=null) pending.Cancel();
                else if(reviewing) CancelReview();
                else if(selecting) CloseBatch();
                else Get<RadioButton>("WindowMode").IsChecked=true;
            }
            if(e.Key==Key.F5 && CanAccept()) {e.Handled=true;Btn("Scan").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));}
        }
        internal async void AcceptPath(string path) {
            if(!CanAccept()) return;
            Get<RadioButton>("FileMode").IsChecked=true;
            PathBox.Text=path;
            await Detect();
        }
        void FileState() {
            bool run=pending!=null;
            bool free=!run && !locked && !reviewing && !selecting;
            PathBox.IsReadOnly=!free;
            Btn("BrowseFile").IsEnabled=Btn("BrowseFolder").IsEnabled=free;
            Btn("ShellMenu").IsEnabled=free;
            Btn("Scan").IsEnabled=!locked && !reviewing && !selecting;
            Btn("Scan").Content=run ? "取消检测" : Snapshot==null ? "开始检测" : "重新检测";
            Get<RadioButton>("WindowMode").IsEnabled=!locked;
            Get<DockPanel>("Results").IsEnabled=!locked;
            Get<DockPanel>("ConfirmPage").IsEnabled=!locked;
            Get<DockPanel>("BatchPage").IsEnabled=!locked;
            Visible("Progress",run || locked);
        }
        void Clear(string title,string body) {
            Snapshot=null;
            Set(Text("TargetName"),"谁在使用这个文件或文件夹？");
            Text("TargetTip").Text="拖入一个目标，或粘贴完整路径后按回车。";
            PathBox.ToolTip=null;
            Get<StackPanel>("Holders").Children.Clear();
            Visible("Results",false);Visible("ConfirmPage",false);Visible("BatchPage",false);Visible("EmptyState",true);
            Text("EmptyTitle").Text=title;Text("EmptyText").Text=body;
            Btn("Review").IsEnabled=false;
        }
        internal async Task Detect(string note=null) {
            if(!CanAccept()) return;
            string path=PathBox.Text;
            if(String.IsNullOrWhiteSpace(path)) {FileNote("请先拖入目标、选择目标或粘贴路径。");PathBox.Focus();return;}
            var source=pending=new CancellationTokenSource();
            FileState();
            Clear("正在检查占用…","正在检查目标及其子项，可按 Esc 取消。");
            FileNote("检索中，不会关闭程序或删除文件。");
            IProgress<int> report=new Progress<int>(n=>{if(pending==source) Text("EmptyText").Text="已检查 "+n+" 项，按 Esc 取消。";});
            try {
                var s=await Task.Run(delegate {
                    var found=Usage.Inspect(path,source.Token,report.Report);
                    OwnerAction.Assess(found,source.Token);
                    return found;
                });
                source.Token.ThrowIfCancellationRequested();
                if(!closed) Display(s,note);
            } catch(OperationCanceledException) {
                Clear("已取消检测","本次结果不完整，未启用操作。");FileNote("没有更改文件。");
            } catch(Exception ex) {
                Clear("无法完成检测",ex.Message);FileNote("请检查目标是否存在，以及当前用户是否有访问权限。");
            } finally {pending=null;source.Dispose();FileState();}
        }
        static TextBlock Line(string s,string color,bool bold=false) {
            return new TextBlock {Text=s,Foreground=Ink(color),TextWrapping=TextWrapping.Wrap,
                FontWeight=bold ? FontWeights.SemiBold : FontWeights.Normal,Margin=new Thickness(0,3,0,3)};
        }
        static Button ActionButton(string label,bool danger=false) {
            return new Button {Content=label,MinHeight=30,FontSize=12,Margin=new Thickness(0,0,6,0),
                Padding=new Thickness(10,0,10,0),Foreground=Ink(danger?"#AC3629":"#174E87")};
        }
        internal static string UsageReport(Scan s) {
            var b=new StringBuilder(s.PathName).AppendLine().AppendLine(s.Totals);
            b.AppendLine("删除或改名冲突 "+s.Blocked+" 项，另有写入冲突 "+s.WriteOnlyConflicts+" 项，访问失败 "+s.Denied+" 项，漏检或跳过 "+s.Missed+" 项");
            if(s.Guard!=null) b.AppendLine(s.Guard);
            foreach(var person in s.People.Values) {
                b.AppendLine(person.Name).AppendLine(person.Image);
                foreach(var item in person.Items) b.AppendLine("  ["+item.State+"] "+item.Path);
            }
            foreach(string problem in s.Issues) b.AppendLine(problem);
            return b.ToString();
        }
        void Display(Scan s,string note) {
            Snapshot=s;
            Visible("EmptyState",false);Visible("Results",true);Visible("ConfirmPage",false);
            Set(Text("TargetName"),Path.GetFileName(s.PathName));
            Text("TargetName").ToolTip=PathBox.ToolTip=s.PathName;
            Text("TargetTip").Text=(s.Entries.Count>0 && s.Entries[0].Data.Folder ? "文件夹及其所有内容" : "当前目标")+"    ·    可拖入新目标";
            PathBox.CaretIndex=PathBox.Text.Length;
            PathBox.ScrollToEnd();
            Text("ResultTitle").Text=(s.People.Count==0 ? (s.Missed>0 ? "未能完整确认占用" : "未发现已知占用进程") : s.People.Count+" 个进程正在使用目标")+
                (s.Conflicts==0 ? "" : "   ·   "+s.Conflicts+" 项存在共享冲突");
            Text("Summary").Text=s.Totals+"  ·  "+s.ReadOnly+" 项只读  ·  "+DateTime.Now.ToString("HH:mm:ss")+" 检测";
            bool warning=!s.Ready || s.Conflicts>0;
            Get<Border>("NoticeBox").Background=Ink(warning ? "#FFF3DD" : "#E7F6F0");
            Text("Notice").Foreground=Ink(warning ? "#814A07" : "#136247");
            Text("Notice").Text=s.Guard??(s.Missed+s.Denied>0 ?
                "有 "+(s.Missed+s.Denied)+" 项未能完整检查或缺少权限，已停用删除。请查看下方详情。" :
                s.Conflicts>0 ? (s.WriteOnlyConflicts>0?"有文件存在写入冲突。":"要移动或重命名，请先保存工作。")+"强制解锁只处理冲突路径，保留原文件。打开同一路径的进程未必都阻止操作。" :
                s.People.Count>0 ? "有程序打开了目标，当前未检测到删除共享冲突。建议先保存工作再处理。" :
                "未检测到共享冲突。删除前会再次核对目标和文件清单。");
            Btn("Review").IsEnabled=s.CanReview;
            Btn("Review").ToolTip=!s.CanReview ? Text("Notice").Text : s.Blocked>0 ?
                "先选择进程解除占用，复检通过后再确认删除" : "默认移入回收站，可选择永久删除";
            int possible=s.People.Values.Count(OwnerAction.Candidate);
            Visible("Unlock",s.Conflicts>0);
            Btn("Unlock").IsEnabled=s.Conflicts>0 && s.Guard==null && s.Missed==0;
            Btn("Unlock").ToolTip=Btn("Unlock").IsEnabled ? "选择涉及共享冲突的进程，解除后保留文件" : Text("Notice").Text;
            Visible("Batch",s.People.Count>0);
            Btn("Batch").IsEnabled=possible>0;
            Btn("Batch").ToolTip=possible>0 ? "查看全部 "+possible+" 个可终止进程，含无共享冲突的进程" : "当前没有可终止的进程，原因见进程详情";
            var stack=Get<StackPanel>("Holders");stack.Children.Clear();
            if(s.Issues.Count>0) {
                var issueList=new Expander {Header="检查详情（最多显示 24 条）",Margin=new Thickness(0,5,0,7),
                    Content=Line(String.Join("\n",s.Issues),"#8C5110"),IsExpanded=s.People.Count==0};
                stack.Children.Add(issueList);
            }
            foreach(var person in s.People.Values.OrderByDescending(x=>x.Conflicts).ThenBy(x=>x.Exe).ThenBy(x=>x.Pid)) {
                var card=new StackPanel();
                var header=new DockPanel();
                var quick=new StackPanel {Orientation=Orientation.Horizontal};
                DockPanel.SetDock(quick,Dock.Right);header.Children.Add(quick);
                var label=Line(person.Name,"#1D3551",true);
                label.VerticalAlignment=VerticalAlignment.Center;label.TextWrapping=TextWrapping.NoWrap;
                label.TextTrimming=TextTrimming.CharacterEllipsis;label.ToolTip=person.Name;
                header.Children.Add(label);card.Children.Add(header);
                var details=new StackPanel {Margin=new Thickness(22,3,0,2)};
                if(person.Image.Length!=0) {
                    var app=Line(person.Image,"#5B7389");app.FontSize=12;app.TextWrapping=TextWrapping.NoWrap;
                    app.TextTrimming=TextTrimming.CharacterEllipsis;app.ToolTip=person.Image;details.Children.Add(app);
                }
                var sorted=person.Items.OrderByDescending(x=>x.Conflict).ThenByDescending(x=>x.Blocked).ToList();
                Func<Entry,string> item=e=>e.State+"   "+(e.Data.Folder ? "目录   " : "")+s.Relative(e.Path);
                var primary=Line(item(sorted[0])+(sorted.Count>1?"    ·    共 "+sorted.Count+" 项":""),
                    person.Conflicts?"#A65B0B":"#466480");
                primary.TextWrapping=TextWrapping.NoWrap;primary.TextTrimming=TextTrimming.CharacterEllipsis;
                primary.ToolTip=sorted[0].Path+"\n展开查看程序路径和更多操作";
                var expand=new Expander {Header=primary,Content=details,IsExpanded=s.People.Count==1};
                card.Children.Add(expand);
                if(sorted.Count>1) {
                    var other=new ListBox {MaxHeight=148,ItemsSource=sorted.Skip(1).Select(item).ToArray(),FontSize=12};
                    details.Children.Add(other);
                }
                var actions=new WrapPanel {Margin=new Thickness(0,9,0,1)};
                var copy=ActionButton("复制 PID");
                copy.Click+=delegate {
                    try {Clipboard.SetText(person.Pid.ToString());FileNote("已复制 PID "+person.Pid);}
                    catch(Exception) {FileNote("剪贴板忙，请重试。");}
                };
                actions.Children.Add(copy);
                var view=ActionButton("查看窗口");
                view.Click+=delegate {
                    if(person.Start==0 || person.Start!=Native.Started(person.Pid)) {FileNote("进程已退出或无法验证，请重新检测。");return;}
                    Get<RadioButton>("WindowMode").IsChecked=true;ListWindows();
                    Get<TextBox>("Search").Text="PID "+person.Pid;
                    Filter();
                    if(!windows.Any(x=>x.Pid==person.Pid)) Status("此进程没有可列出的窗口，可切回文件占用继续操作。");
                };
                actions.Children.Add(view);
                if(OwnerAction.Candidate(person) && s.Guard==null && s.Missed==0) {
                    if(person.HasWindow) {
                        var close=ActionButton("请求关闭…");
                        close.Click+=async delegate {await OwnerPrompt(s,person,false);};
                        quick.Children.Add(close);
                    }
                    var kill=ActionButton("强制终止…",true);
                    kill.Click+=async delegate {await OwnerPrompt(s,person,true);};
                    quick.Children.Add(kill);
                } else card.Children.Add(Line(person.Restriction??"无法安全终止此进程","#81500B"));
                details.Children.Add(actions);
                stack.Children.Add(new Border {Child=card,Padding=new Thickness(7,6,2,6),
                    Margin=new Thickness(0,0,5,0),BorderBrush=Ink("#DAE5F0"),BorderThickness=new Thickness(0,0,0,1)});
            }
            if(s.People.Count==0 && s.Issues.Count==0) {
                stack.Children.Add(Line(Path.GetFileName(s.PathName),"#193550",true));
                stack.Children.Add(Line(s.PathName,"#597189"));
            }
            Get<ScrollViewer>("FileScroll").ScrollToTop();
            FileNote(note??(s.Missed==0 && (s.People.Count>0 || s.Blocked>0) ?
                "发现进程退出或冲突解除时自动复检。按 F5 可完整刷新。" : "按 F5 重新检测。检测不会修改文件。"));
        }
        void BeginBatch(Purpose mode) {
            bool nextDelete=mode==Purpose.Delete;
            if(!CanAccept() || Snapshot==null || (nextDelete && !Snapshot.CanReview) ||
                (mode==Purpose.Unlock && (Snapshot.Conflicts==0 || Snapshot.Guard!=null || Snapshot.Missed!=0))) return;
            var scan=Snapshot;
            selecting=true;purpose=mode;
            Visible("Results",false);Visible("BatchPage",true);FileState();
            Text("BatchHeading").Text=nextDelete?"第 1 步    解除占用，再核对删除范围":
                mode==Purpose.Unlock?"解除占用，保留原文件":"选择要强制终止的进程";
            Set(Text("BatchPath"),scan.PathName);
            var owners=scan.People.Values.Where(h=>mode==Purpose.All || (nextDelete?h.Blocking:h.Conflicts))
                .OrderByDescending(OwnerAction.Candidate).ThenBy(h=>h.Exe).ThenBy(h=>h.Pid).ToList();
            bool tools=owners.Any(h=>h.Exe.EndsWith("-mcp.exe",StringComparison.OrdinalIgnoreCase) ||
                h.Image.IndexOf(@"\.codex\mcp\",StringComparison.OrdinalIgnoreCase)>=0);
            Text("BatchWarning").Text=(mode==Purpose.All?"含未阻止删除的进程。":"同一路径的进程未必都阻止操作。")+
                (tools?"终止进程可能中断 Codex 等应用的任务。":"强制终止可能丢失未保存的工作。")+
                "请核对勾选项。此步不会删除文件。";
            choices.Clear();
            var host=Get<StackPanel>("OwnerChoices");host.Children.Clear();
            foreach(var person in owners) {
                bool allowed=OwnerAction.Candidate(person);
                var row=new DockPanel();
                var flag=Line(!allowed ? "跳过" : person.HasWindow ? "有窗口" : "后台",allowed?"#456580":"#97541F");
                flag.Margin=new Thickness(6,0,4,0);DockPanel.SetDock(flag,Dock.Right);row.Children.Add(flag);
                var title=Line(person.Name,"#17334E",true);
                title.Margin=new Thickness(0);title.TextTrimming=TextTrimming.CharacterEllipsis;title.TextWrapping=TextWrapping.NoWrap;
                row.Children.Add(title);
                var item=person.Items.FirstOrDefault(x=>x.Blocked)??person.Items.FirstOrDefault(x=>x.Conflict)??person.Items[0];
                var cb=new CheckBox {Tag=person,IsEnabled=allowed,IsChecked=allowed,Content=row,
                    HorizontalContentAlignment=HorizontalAlignment.Stretch,VerticalContentAlignment=VerticalAlignment.Center,
                    Padding=new Thickness(7,5,1,5),Cursor=allowed ? Cursors.Hand : Cursors.Arrow,
                    ToolTip=person.Image+"\n"+item.Path};
                cb.Click+=delegate {UpdateBatch();};
                choices.Add(cb);
                var line=new StackPanel();line.Children.Add(cb);
                if(!allowed) line.Children.Add(Line(person.Restriction??"无法确认身份，已跳过","#90552E"));
                host.Children.Add(new Border {Child=line,Padding=new Thickness(4,3,3,3),BorderBrush=Ink("#E1E9F0"),BorderThickness=new Thickness(0,0,0,1)});
            }
            if(!choices.Any(c=>c.IsEnabled))
                host.Children.Add(Line("无法自动解除当前占用。请先关闭使用该路径的程序，再点“仅复检”。","#8A4B15"));
            UpdateBatch();Get<ScrollViewer>("BatchScroll").ScrollToTop();
            Btn("BackBatch").Focus();
            FileNote(nextDelete?"解除后另行确认删除。不会自动终止新进程。":
                mode==Purpose.Unlock?"正常关闭仅对有窗口的程序有效。强制终止会结束整个进程，冲突解除后停止。":
                "若已手动关闭程序，可直接点“仅复检”。Esc 返回。");
        }
        void UpdateBatch() {
            int total=choices.Count(x=>x.IsEnabled),selected=choices.Count(x=>x.IsEnabled && x.IsChecked==true);
            var all=Get<CheckBox>("AllOwners");
            all.IsEnabled=total>0;
            all.IsChecked=total==0 || selected==0 ? false : selected==total ? true : (bool?)null;
            Text("BatchCount").Text="已选 "+selected+" / "+total+" 个可终止进程";
            int normal=choices.Count(x=>x.IsEnabled && x.IsChecked==true && ((Holder)x.Tag).HasWindow);
            Visible("CloseSelected",purpose!=Purpose.All && choices.Any(x=>x.IsEnabled && ((Holder)x.Tag).HasWindow));
            Btn("CloseSelected").Content="请求关闭 "+normal+" 个";
            Btn("CloseSelected").IsEnabled=normal>0;
            Btn("RunBatch").IsEnabled=selected>0;
            Btn("RunBatch").Content=purpose==Purpose.Unlock ? "强制终止 "+selected+" 个并解锁" : "确认终止 "+selected+" 个并复检";
        }
        void CloseBatch() {
            if(locked) return;
            selecting=false;purpose=Purpose.All;choices.Clear();Get<StackPanel>("OwnerChoices").Children.Clear();
            Visible("BatchPage",false);Visible("Results",true);FileState();
            FileNote("已返回检测结果，没有执行批量操作。");
        }
        enum BatchAction { Recheck,Request,Force }
        async Task RunBatch(BatchAction action) {
            if(locked || !selecting || Snapshot==null) return;
            var plan=Snapshot;var mode=purpose;
            var chosen=choices.Where(x=>x.IsEnabled && x.IsChecked==true).Select(x=>(Holder)x.Tag).ToArray();
            if(action==BatchAction.Request) chosen=chosen.Where(x=>x.HasWindow).ToArray();
            if(action!=BatchAction.Recheck && chosen.Length==0) return;
            string note=null;
            bool failed=false;
            locked=true;FileState();FileNote("正在复核目标、进程身份和实时占用…");
            try {
                if(action!=BatchAction.Recheck) note=await Task.Run(delegate {
                    return OwnerAction.EndSelected(plan,chosen,mode,action==BatchAction.Force);
                });
            } catch(Exception e) {note="操作停止。"+e.Message;failed=true;}
            finally {locked=false;CloseBatch();}
            await Detect(note);
            if(failed || !FilesActive || Snapshot==null || Snapshot.PathName!=plan.PathName ||
               Snapshot.Entries.Count==0 || !Snapshot.Entries[0].Data.SameId(plan.Entries[0].Data)) return;
            if(mode==Purpose.Unlock) {
                if(Snapshot.Ready && Snapshot.Conflicts==0) {
                    Text("Notice").Text="已复检，未发现共享冲突。已保留目标，可以重试原操作。";
                    FileNote(note??"未结束任何进程。");
                } else if(Snapshot.Conflicts>0) {
                    FileNote("仍有 "+Snapshot.Conflicts+" 项共享冲突。"+(note??"请先关闭相关程序。"));
                }
            } else if(mode==Purpose.Delete && Snapshot.Ready) {
                Review();FileNote((note??"占用已解除。")+" 请核对范围，确认后才会删除。");
            }
        }
        async Task OwnerPrompt(Scan s,Holder p,bool force) {
            if(Snapshot!=s || !CanAccept())return;
            string question=(force?"强制结束此进程？未保存的工作可能丢失。":"请求关闭此程序的主窗口？请先保存工作。")+
                "\n\n"+p.Name+"\n"+p.Image+"\n\n相关路径\n"+(p.Items.FirstOrDefault(x=>x.Blocked)??p.Items[0]).Path+
                "\n\n同一进程还可能在处理其他文件。此步骤不会删除文件。";
            dialogBusy=true;
            try {
                if(MessageBox.Show(Form,question,force?"确认强制结束":"请求程序正常退出",MessageBoxButton.YesNo,
                    MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes) return;
            } finally {dialogBusy=false;}
            if(Snapshot!=s || !CanAccept()) return;
            locked=true;FileState();string note;
            try {note=await Task.Run(delegate {return OwnerAction.Act(s,p,force);});}
            catch(Exception ex) {note="操作未完成。"+ex.Message;}
            finally {locked=false;FileState();}
            await Detect(note);
        }
        bool Confirmed() {
            return reviewing && !locked && Snapshot!=null && Snapshot.Ready &&
                Confirmation.Text==Path.GetFileName(Snapshot.PathName) && Confirmation.Text.Length>0;
        }
        void UpdateMode() {
            bool permanent=BypassBin.IsChecked==true;
            Confirmation.Clear();
            Btn("Commit").IsEnabled=false;
            Text("ReviewTitle").Text=permanent?"核对永久删除范围":"核对移入回收站的内容";
            Text("ReviewTitle").Foreground=Ink(permanent?"#A22F25":"#174E87");
            Btn("Commit").Content=permanent?"确认永久删除":"移入回收站";
            Btn("Commit").Background=Btn("Commit").BorderBrush=Ink(permanent?"#AB3027":"#1058AF");
            BypassBin.Foreground=Ink(permanent?"#A22F25":"#193550");
            Get<Border>("ReviewNoteBox").Background=Ink(permanent?"#FFF2EA":"#EAF3FF");
            Text("ReviewNote").Foreground=Ink(permanent?"#84371D":"#184C7B");
            Text("ReviewNote").Text=permanent?
                "将永久删除整个目标和其中所有内容，包括只读文件。不会进入回收站。删除过程中如有失败，已删部分无法撤销。同步目录的变动也可能影响其他设备。":
                "将整个目标移入 Windows 回收站，可在清空前从回收站还原。若无法回收，工具会停止，不会自动改为永久删除。同步目录的变动也可能影响其他设备。";
        }
        void Review() {
            if(!CanAccept() || Snapshot==null || !Snapshot.CanReview) return;
            if(!Snapshot.Ready) {BeginBatch(Purpose.Delete);return;}
            reviewing=true;BypassBin.IsChecked=false;UpdateMode();
            Text("ReviewPath").Text=Snapshot.PathName;
            Text("ReviewCount").Text=Snapshot.Totals+"  ·  "+Snapshot.ReadOnly+" 项只读  ·  "+Snapshot.People.Count+" 个进程正在使用";
            Text("TypePrompt").Text="请输入目标名称（含扩展名）以确认\n"+Path.GetFileName(Snapshot.PathName);
            Visible("Results",false);Visible("ConfirmPage",true);FileState();Confirmation.Focus();
            FileNote("Esc 取消。确认时会重新检测，发现变化就停止。");
        }
        void CancelReview() {
            if(locked) return;
            reviewing=false;BypassBin.IsChecked=false;Confirmation.Clear();Visible("ConfirmPage",false);Visible("Results",true);FileState();
            FileNote("已取消，未删除任何文件。");
        }
        async Task Commit() {
            if(!Confirmed()) return;
            bool permanent=BypassBin.IsChecked==true;
            Scan plan=Snapshot;locked=true;FileState();
            FileNote("正在重新检查目标和文件清单…");
            IProgress<int> step=new Progress<int>(n=>{if(locked) FileNote("正在处理 "+n+" / "+plan.Entries.Count+" 项…");});
            try {
                int count=permanent ?
                    await Task.Run(delegate {return Usage.RemovePermanently(plan,step.Report);}) :
                    await Recycle.MoveAsync(plan);
                Clear(permanent?"已永久删除":"已移入回收站",plan.PathName+"\n共处理 "+count+" 项。");
                FileNote(permanent?"永久删除已完成。":"需要撤销时，请在 Windows 回收站中找到目标并选择“还原”。");
            } catch(Exception ex) {
                Clear(permanent?"永久删除未完成":"未能确认已移入回收站",ex.Message);
                FileNote(permanent?"请重新检测剩余项目。不会自动重试。":"未改用永久删除。请核对原位置和回收站后重新检测。");
            } finally {
                locked=false;reviewing=false;BypassBin.IsChecked=false;Confirmation.Clear();FileState();
            }
        }
    }
}
