using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Flagship.Builder.VM;
using Microsoft.Win32;

namespace Flagship.Builder;

/// <summary>
/// Single-window Builder wizard. Three drop-rows (Recipe → ISO → USB
/// Drive) stacked vertically, a big Bake button below, and a collapsed
/// log drawer at the bottom. Mirrors apps/builder-mac's WizardView 1:1.
///
/// The wizard model (state + native pipeline orchestration) lives in Wizard.cs and is
/// surfaced as DataContext; drag/drop + file picker glue stays here
/// because WPF couples those to the visual tree.
/// </summary>
public partial class MainWindow : Window
{
    private readonly Wizard _wizard;
    private readonly TrayIcon _trayIcon;
    private readonly QuitGate _quitGate;

    public MainWindow() : this(null) { }

    /// <param name="resume">Servers to start again once the window is up: the ones that ran in the copy that
    /// restarted as administrator (W10).</param>
    public MainWindow(IReadOnlyList<string>? resume)
    {
        _wizard = new Wizard();
        DataContext = _wizard;
        InitializeComponent();
        Title = StudioVersion.WindowTitle();
        WifiPasswordBox.Password = _wizard.WifiPassword;
        _trayIcon = new TrayIcon(this, _wizard.Vm);
        // Every exit path (window X, File > Exit, tray Quit, restart elevated)
        // closes this window, and closing the last window ends the app. QEMU
        // would outlive it, so the close waits for the servers to power off.
        _quitGate = new QuitGate(
            () => _wizard.Vm.HasLiveServers,
            ShutDownServersAsync,
            () => Dispatcher.BeginInvoke(new Action(Close)));
        Closing += (_, e) =>
        {
            if (_quitGate.ShouldHoldClose()) e.Cancel = true;
        };
        Closed += (_, _) => _trayIcon.Dispose();
        // Kick off the initial disk scan once the window is up. We
        // intentionally do this after the constructor finishes so the
        // first frame paints with empty rows; the picker fills in as
        // WMIC returns.
        Loaded += (_, _) =>
        {
            _wizard.LaunchPairing();
            _ = _wizard.RefreshDisksAsync();
            foreach (var name in resume ?? Array.Empty<string>())
                if (_wizard.Vm.Server(name) is { CanStart: true })
                    _ = _wizard.Vm.PowerOnAsync(name);
        };
        // Auto-scroll the log when new lines arrive.
        _wizard.LogLines.CollectionChanged += (_, _) =>
        {
            Dispatcher.InvokeAsync(() => LogScroller?.ScrollToEnd());
        };
        // A sealed guest awaiting unlock produces no state change while it waits,
        // so nothing re-renders and the "taking longer than expected" advisory
        // would never appear on its own. Tick a slow UI timer that re-raises the
        // time-derived bindings for any awaiting-unlock server (cheap; a no-op
        // otherwise). Mirrors the Mac TimelineView / Linux GLib timeout.
        var stallTimer = new System.Windows.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(30),
        };
        stallTimer.Tick += (_, _) =>
        {
            foreach (var s in _wizard.Vm.Servers)
                if (s.StateKind is VMStateKind.AwaitingPhoneUnlock or VMStateKind.Installing)
                    s.RefreshTimeDerivedState();
        };
        stallTimer.Start();
    }

    // ---- Top menu ----

    private void MenuNewServer_Click(object sender, RoutedEventArgs e)
    {
        CloseConsole();
        _wizard.ReturnToPairingCover();
    }

    /// <summary>
    /// The elevated copy must not start while this one still runs servers: it
    /// would find their disks in use, and quitting is a power cut to them
    /// otherwise. So the owner is told, the servers shut down gracefully
    /// first, and only then does the elevated copy start.
    /// </summary>
    private async void MenuRestartElevated_Click(object sender, RoutedEventArgs e)
    {
        if (_quitGate.IsShuttingDown) return;
        var live = _wizard.Vm.Servers.Count(s => s.CanStop || s.CanCancelInstall);
        if (live > 0)
        {
            var answer = MessageBox.Show(this,
                Strings.F("restartingAsAdministratorFirstShutsDown", (live == 1 ? "server" : Strings.F("servers", live))) +
                Strings.T("eachPowersOffGracefullyWhichCan") +
                Strings.T("startThemAgainAfterTheRestart"),
                Strings.T("restartAsAdministrator"), MessageBoxButton.OKCancel, MessageBoxImage.Warning);
            if (answer != MessageBoxResult.OK) return;
        }
        // W10: start the elevated copy FIRST. A No at the UAC prompt, or a timeout, must leave every server running;
        // only once the elevated copy exists do the servers shut down, and it starts again the ones that ran.
        var resume = _wizard.Vm.Servers.Where(s => s.CanStop).Select(s => s.Name).ToArray();
        try
        {
            var executable = Environment.ProcessPath
                ?? throw new InvalidOperationException("Could not locate the Flagship Studio executable.");
            Process.Start(new ProcessStartInfo(executable)
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = AppContext.BaseDirectory,
                Arguments = ElevationHandoff.Arguments(Environment.ProcessId, resume),
            });
        }
        catch (System.ComponentModel.Win32Exception error) when (error.NativeErrorCode == 1223)
        {
            // UAC was cancelled; nothing was stopped, so this window simply stays.
            return;
        }
        catch (Exception error)
        {
            MessageBox.Show(this, error.Message, Strings.T("couldNotRestartAsAdministrator"),
                MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }
        if (live > 0) await ShutDownServersAsync();
        Close();
    }

    private void MenuExit_Click(object sender, RoutedEventArgs e) => Close();

    private async Task ShutDownServersAsync()
    {
        string status = Strings.T("shuttingDownYourServers");
        CloseConsole();
        Title = Strings.F("flagshipStudio", status);
        IsEnabled = false;
        _trayIcon.SetStatus(status);
        await _wizard.Vm.ShutDownAllAsync();
    }

    private void MenuDocumentation_Click(object sender, RoutedEventArgs e)
        => OpenUrl("https://flagshipserver.com/docs");

    private void MenuReportIssue_Click(object sender, RoutedEventArgs e)
        => OpenUrl("https://flagshipserver.com/security#report");

    private void MenuAbout_Click(object sender, RoutedEventArgs e)
        => MessageBox.Show(this,
            Strings.F("flagshipStudioBuildAndHostYour", StudioVersion.CurrentDisplay),
            Strings.T("aboutFlagshipStudio"), MessageBoxButton.OK, MessageBoxImage.Information);

    private static void OpenUrl(string url)
        => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });

    private void EnterRecipeFileMode_Click(object sender, RoutedEventArgs e) => _wizard.EnterRecipeFileMode();
    private void ReturnToPairing_Click(object sender, RoutedEventArgs e) => _wizard.ReturnToPairingCover();
    private void PasteRecipe_Click(object sender, RoutedEventArgs e)
    {
        if (Clipboard.ContainsText()) _wizard.AcceptRecipeText(Clipboard.GetText());
        else _wizard.AcceptRecipeText(string.Empty);
    }
    private void BrowseRecipe_Click(object sender, RoutedEventArgs e) => BrowseForRecipe();
    private void PairingHome_DragOver(object sender, DragEventArgs e) => HandleDragOver(e);
    private void PairingHome_Drop(object sender, DragEventArgs e)
    {
        var path = ExtractDroppedFile(e);
        if (path != null) _wizard.AcceptRecipeFile(path);
    }
    private void SimpleMode_Click(object sender, RoutedEventArgs e) => _wizard.Mode = BuilderMode.Simple;
    private void AdvancedMode_Click(object sender, RoutedEventArgs e) => _wizard.Mode = BuilderMode.Advanced;
    private void QuickMode_Click(object sender, RoutedEventArgs e) => _wizard.Mode = BuilderMode.Quick;
    private void WifiPassword_Changed(object sender, RoutedEventArgs e) { if (sender is PasswordBox box) _wizard.WifiPassword = box.Password; }
    // ---- Recipe row ----

    private void RecipeRow_DragEnter(object sender, DragEventArgs e) => HandleDragEnter(RecipeRow, e);
    private void RecipeRow_DragOver(object sender, DragEventArgs e) => HandleDragOver(e);
    private void RecipeRow_DragLeave(object sender, DragEventArgs e) => HandleDragLeave(RecipeRow);
    private void RecipeRow_Drop(object sender, DragEventArgs e)
    {
        HandleDragLeave(RecipeRow);
        var path = ExtractDroppedFile(e);
        if (path != null) _wizard.AcceptRecipeFile(path);
    }

    private void RecipeRow_Click(object sender, System.Windows.Input.MouseButtonEventArgs e) => BrowseForRecipe();

    private void BrowseForRecipe()
    {
        var dialog = new OpenFileDialog
        {
            Title = Strings.T("pickRecipeJson"),
            Filter = "Recipe (*.json)|*.json|All files|*.*",
            CheckFileExists = true,
        };
        if (dialog.ShowDialog(this) == true)
            _wizard.AcceptRecipeFile(dialog.FileName);
    }
    // ---- ISO row ----

    private void IsoRow_DragEnter(object sender, DragEventArgs e) => HandleDragEnter(IsoRow, e);
    private void IsoRow_DragOver(object sender, DragEventArgs e) => HandleDragOver(e);
    private void IsoRow_DragLeave(object sender, DragEventArgs e) => HandleDragLeave(IsoRow);
    private void IsoRow_Drop(object sender, DragEventArgs e)
    {
        HandleDragLeave(IsoRow);
        var path = ExtractDroppedFile(e);
        if (path != null) _wizard.AcceptIsoFile(path);
    }

    private void IsoRow_Click(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = Strings.T("pickADebianInstallerIso"),
            Filter = "ISO image (*.iso)|*.iso|All files|*.*",
            CheckFileExists = true,
        };
        if (dialog.ShowDialog(this) == true)
        {
            _wizard.AcceptIsoFile(dialog.FileName);
        }
    }

    // ---- Disk row ----

    private async void RefreshDisks_Click(object sender, RoutedEventArgs e)
    {
        await _wizard.RefreshDisksAsync();
    }

    // ---- Bake ----

    private async void Bake_Click(object sender, RoutedEventArgs e)
    {
        if (_wizard.IsRunning)
        {
            _wizard.Cancel();
        }
        else
        {
            await _wizard.RunBakeAsync();
        }
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e)
    {
        _wizard.ClearLog();
    }

    // ---- Phone pairing ----

    private void StartPairing_Click(object sender, RoutedEventArgs e)
        => _wizard.StartPairing();

    private void DownloadNewStudio_Click(object sender, RoutedEventArgs e)
        => OpenUrl(PairSession.StudioDownloadUrl);

    private void RetryAfterRefusal_Click(object sender, RoutedEventArgs e)
        => _wizard.RetryAfterRefusal();

    private void CancelPairing_Click(object sender, RoutedEventArgs e)
        => _wizard.ReturnToPairingCover();

    // ---- Destination chooser + Host here ----

    private void ChooseUsb_Click(object sender, RoutedEventArgs e)
        => _wizard.Destination = ServerDestination.BurnToUSB;

    private async void ChooseHostHere_Click(object sender, RoutedEventArgs e)
        => await _wizard.ChooseHostHereAsync();

    private void BackToChooser_Click(object sender, RoutedEventArgs e)
        => _wizard.Destination = null;

    private async void CreateHostHere_Click(object sender, RoutedEventArgs e)
        => await _wizard.RunHostHereAsync();

    // ---- Hosted-server sidebar + detail ----

    private void AddServer_Click(object sender, RoutedEventArgs e)
    {
        CloseConsole();
        _wizard.ReturnToPairingCover();
    }

    private void ServerList_SelectionChanged(object sender, SelectionChangedEventArgs e)
        => CloseConsole();

    private async void StartServer_Click(object sender, RoutedEventArgs e)
    {
        if (_wizard.SelectedServerName is string name)
            await _wizard.Vm.PowerOnAsync(name);
    }

    private async void StopServer_Click(object sender, RoutedEventArgs e)
    {
        CloseConsole();
        if (_wizard.SelectedServerName is string name)
            await _wizard.Vm.PowerOffAsync(name);
    }

    private async void RetryInstall_Click(object sender, RoutedEventArgs e)
    {
        if (_wizard.SelectedServerName is string name)
            await _wizard.Vm.BeginInstallAsync(name);
    }

    private async void CancelInstall_Click(object sender, RoutedEventArgs e)
    {
        if (_wizard.SelectedServerName is string name)
            await _wizard.Vm.CancelInstallAsync(name);
    }

    private async void DeleteServer_Click(object sender, RoutedEventArgs e)
        => await DeleteSelectedAsync();

    private async Task DeleteSelectedAsync()
    {
        if (_wizard.SelectedServerName is not string name) return;
        var fqdn = _wizard.SelectedServer?.Fqdn ?? name;
        var choice = MessageBox.Show(
            this,
            Strings.F("deleteTheVmAndItsEncrypted", fqdn) +
            Strings.T("theServersIdentityStaysWithYour") +
            Strings.T("copiesOnYourPhoneOrPeersStay"),
            Strings.T("deleteThisServer"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (choice != MessageBoxResult.Yes) return;
        CloseConsole();
        await _wizard.Vm.DeleteServerAsync(name);
        _wizard.SelectedServerName = null;
    }

    // ---- Sidebar row actions (⋯ button / right-click / double-click) ----
    //
    // The owner's model: select a hosted VM in the sidebar and act on it right
    // there — no round-trip through the detail pane. Every action first selects
    // the row's server (so the detail pane follows along), then reuses the same
    // logic the detail-pane buttons call. SSH/console are debug-VM-only, gated
    // in XAML on ConsoleEnabled AND at the hypervisor layer (a production VM
    // never gets a forwarded port). This is ALWAYS a local, app-hosted VM — the
    // app never relays SSH to a box running elsewhere.

    private static HostedServer? RowServer(object sender)
        => (sender as FrameworkElement)?.DataContext as HostedServer;

    /// <summary>Left-click on the ⋯ button opens the row's actions menu (WPF
    /// already opens it on right-click).</summary>
    private void ServerRowMenu_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button b && b.DataContext is HostedServer s)
        {
            _wizard.SelectedServerName = s.Name;
            // The menu lives on the row Grid (the button's templated parent
            // chain); find and open it, anchored to the button.
            var menu = FindRowContextMenu(b);
            if (menu != null)
            {
                menu.PlacementTarget = b;
                menu.IsOpen = true;
            }
        }
        e.Handled = true;
    }

    private static ContextMenu? FindRowContextMenu(DependencyObject start)
    {
        var node = start;
        while (node != null)
        {
            if (node is FrameworkElement fe && fe.ContextMenu != null) return fe.ContextMenu;
            node = System.Windows.Media.VisualTreeHelper.GetParent(node);
        }
        return null;
    }

    private void ServerList_MouseDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        // The first click of the double already selected the row. Ignore a
        // double-click that landed on the ⋯ button (it has its own action).
        if (e.OriginalSource is DependencyObject src && FindAncestorButton(src) != null) return;
        if (_wizard.SelectedServer is not HostedServer s) return;
        // Double-click is the shortcut to the primary debug action — SSH into a
        // running debug VM. A non-debug VM just stays selected (no SSH surface).
        if (s.ConsoleEnabled) OpenSshFor(s.Name);
    }

    private static Button? FindAncestorButton(DependencyObject start)
    {
        var node = start;
        while (node != null)
        {
            if (node is Button b) return b;
            node = System.Windows.Media.VisualTreeHelper.GetParent(node);
        }
        return null;
    }

    private void ServerRow_OpenSsh_Click(object sender, RoutedEventArgs e)
    {
        if (RowServer(sender) is not HostedServer s) return;
        _wizard.SelectedServerName = s.Name;
        OpenSshFor(s.Name);
    }

    private void ServerRow_OpenConsole_Click(object sender, RoutedEventArgs e)
    {
        if (RowServer(sender) is not HostedServer s) return;
        _wizard.SelectedServerName = s.Name;
        // The console UI is in the detail pane; selecting shows it, then open it
        // once the selection change (which closes any prior console) has run.
        Dispatcher.InvokeAsync(() =>
        {
            if (ConsoleToggle != null) ConsoleToggle.IsChecked = true;
        });
    }

    private async void ServerRow_Start_Click(object sender, RoutedEventArgs e)
    {
        if (RowServer(sender) is not HostedServer s) return;
        _wizard.SelectedServerName = s.Name;
        await _wizard.Vm.PowerOnAsync(s.Name);
    }

    private async void ServerRow_Stop_Click(object sender, RoutedEventArgs e)
    {
        if (RowServer(sender) is not HostedServer s) return;
        _wizard.SelectedServerName = s.Name;
        CloseConsole();
        await _wizard.Vm.PowerOffAsync(s.Name);
    }

    private async void ServerRow_CancelInstall_Click(object sender, RoutedEventArgs e)
    {
        if (RowServer(sender) is not HostedServer s) return;
        _wizard.SelectedServerName = s.Name;
        await _wizard.Vm.CancelInstallAsync(s.Name);
    }

    private async void ServerRow_Delete_Click(object sender, RoutedEventArgs e)
    {
        if (RowServer(sender) is not HostedServer s) return;
        _wizard.SelectedServerName = s.Name;
        await DeleteSelectedAsync();
    }

    // ---- Debug serial console (only reachable for debug-grant recipes:
    //      a production VM has no console device, so the toggle itself is
    //      collapsed and there is nothing to connect to) ----

    private SerialConsoleSession? _console;

    private void ConsoleToggle_Checked(object sender, RoutedEventArgs e)
    {
        if (_wizard.SelectedServerName is not string name) return;
        var host = _wizard.Vm.Host(name);
        if (host is null || host.SerialPort == 0)
        {
            ConsoleHint.Visibility = Visibility.Visible;
            ConsoleToggle.IsChecked = false;
            return;
        }
        ConsoleHint.Visibility = Visibility.Collapsed;
        ConsolePanel.Visibility = Visibility.Visible;
        ConsoleOutput.Clear();
        var session = new SerialConsoleSession();
        session.Output += text => Dispatcher.InvokeAsync(() =>
        {
            ConsoleOutput.AppendText(text);
            // Keep the buffer bounded.
            if (ConsoleOutput.Text.Length > 200_000)
                ConsoleOutput.Text = ConsoleOutput.Text[^150_000..];
            ConsoleScroller.ScrollToEnd();
        });
        _console = session;
        _ = session.ConnectAsync(host.SerialPort);
        ConsoleInput.Focus();
    }

    private void ConsoleToggle_Unchecked(object sender, RoutedEventArgs e) => CloseConsole();

    private void OpenSsh_Click(object sender, RoutedEventArgs e)
    {
        if (_wizard.SelectedServerName is string name) OpenSshFor(name);
    }

    /// <summary>
    /// Open the built-in OpenSSH client at a hosted debug VM's forwarded
    /// loopback port. The forward exists only for a running debug VM (a
    /// production VM never gets one — guarded in QemuCommandLine), and it always
    /// targets a VM this app is hosting on THIS machine: 127.0.0.1:&lt;port&gt;.
    /// The guest's own debug gate still governs whether the login is accepted.
    /// </summary>
    private void OpenSshFor(string name)
    {
        var host = _wizard.Vm.Host(name);
        if (host is null || host.SshPort == 0)
        {
            MessageBox.Show(this,
                Strings.T("sshIsAvailableOnceTheServer"),
                Strings.T("openInSsh"), MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = SshLaunch.CmdKArguments(host.SshPort),
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, Strings.F("couldntLaunchSsh", ex.Message),
                Strings.T("openInSsh"), MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void ConsoleInput_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key != System.Windows.Input.Key.Enter) return;
        _console?.Send(ConsoleInput.Text + "\n");
        ConsoleInput.Clear();
        e.Handled = true;
    }

    private void CloseConsole()
    {
        _console?.Dispose();
        _console = null;
        if (ConsolePanel != null) ConsolePanel.Visibility = Visibility.Collapsed;
        if (ConsoleHint != null) ConsoleHint.Visibility = Visibility.Collapsed;
        if (ConsoleToggle != null) ConsoleToggle.IsChecked = false;
    }

    // ---- Mode toggle ----

    private void ModeToggle_Click(object sender, RoutedEventArgs e)
    {
        // Flip between Simple (server-manifest base) and Advanced (user ISO).
        _wizard.Mode = _wizard.Mode == BuilderMode.Simple ? BuilderMode.Advanced : BuilderMode.Simple;
    }

    // ---- Drag-drop helpers ----

    private static void HandleDragEnter(Border row, DragEventArgs e)
    {
        if (e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            DragHelper.SetIsDragOver(row, true);
            e.Effects = DragDropEffects.Copy;
        }
        else
        {
            e.Effects = DragDropEffects.None;
        }
        e.Handled = true;
    }

    private static void HandleDragOver(DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop)
            ? DragDropEffects.Copy
            : DragDropEffects.None;
        e.Handled = true;
    }

    private void HandleDragLeave(Border row)
    {
        DragHelper.SetIsDragOver(row, false);
    }

    private static string? ExtractDroppedFile(DragEventArgs e)
    {
        if (!e.Data.GetDataPresent(DataFormats.FileDrop)) return null;
        var paths = e.Data.GetData(DataFormats.FileDrop) as string[];
        return paths?.FirstOrDefault();
    }
}

/// <summary>
/// Attached property carrying the transient "drag-over" state for a
/// drop-row Border. Styles in App.xaml trigger on this without
/// stomping on Tag (which carries the bound ready/error visual).
/// </summary>
public static class DragHelper
{
    public static readonly DependencyProperty IsDragOverProperty =
        DependencyProperty.RegisterAttached(
            "IsDragOver", typeof(bool), typeof(DragHelper),
            new PropertyMetadata(false));

    public static bool GetIsDragOver(DependencyObject d) => (bool)d.GetValue(IsDragOverProperty);
    public static void SetIsDragOver(DependencyObject d, bool value) => d.SetValue(IsDragOverProperty, value);
}

// ---- Tiny converters used by MainWindow.xaml ----
/// <summary>Renders the native pairing payload as a crisp QR bitmap.</summary>
public sealed class PairingPayloadToImageConverter : IValueConverter
{
    public object? Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not string payload || string.IsNullOrWhiteSpace(payload)) return null;
        using var data = QRCoder.QRCodeGenerator.GenerateQrCode(
            payload, QRCoder.QRCodeGenerator.ECCLevel.M);
        var png = new QRCoder.PngByteQRCode(data).GetGraphic(8);
        using var stream = new MemoryStream(png, writable: false);
        var bitmap = new BitmapImage();
        bitmap.BeginInit();
        bitmap.CacheOption = BitmapCacheOption.OnLoad;
        bitmap.StreamSource = stream;
        bitmap.EndInit();
        bitmap.Freeze();
        return bitmap;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}
/// <summary>
/// Bool → Visibility. Pass ConverterParameter="invert" to flip.
/// </summary>
public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var v = value is bool b && b;
        if (parameter is string s && s.Equals("invert", StringComparison.OrdinalIgnoreCase)) v = !v;
        return v ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>null → Visible, non-null → Collapsed.</summary>
public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is null ? Visibility.Visible : Visibility.Collapsed;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>non-null → Visible, null/empty → Collapsed.</summary>
public sealed class NotNullToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is null) return Visibility.Collapsed;
        if (value is string s && string.IsNullOrEmpty(s)) return Visibility.Collapsed;
        return Visibility.Visible;
    }
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>
/// Label for the mode-switch link: it names the OTHER mode (the one a click
/// switches TO), so it reads like an action. Simple ⇒ "Advanced…", and
/// vice-versa.
/// </summary>
public sealed class ModeToggleLabelConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is BuilderMode m && m == BuilderMode.Simple ? Strings.T("advanced") : Strings.T("simple");
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>
/// Map log-line stream to a foreground brush — stdout/text-default, stderr/red.
/// </summary>
public sealed class StreamToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var isErr = value is LogStream s && s == LogStream.Stderr;
        var key = isErr ? "FB.Danger" : "FB.Text";
        return Application.Current.TryFindResource(key) as Brush ?? Brushes.Black;
    }
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>bool → !bool (for IsEnabled bindings).</summary>
public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is not bool b || !b;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>
/// VM state → status brush, matching the Mac sidebar's stateColor: running
/// green, installing/sealed amber, failed red, everything else muted.
/// </summary>
public sealed class StateKindToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var key = value is VMStateKind kind ? kind switch
        {
            VMStateKind.Running => "FB.Success",
            VMStateKind.AwaitingPhoneUnlock or VMStateKind.Installing => "FB.Warning",
            VMStateKind.Failed => "FB.Danger",
            _ => "FB.TextMuted",
        } : "FB.TextMuted";
        return Application.Current.TryFindResource(key) as Brush ?? Brushes.Gray;
    }
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>VM state → status-card glyph.</summary>
public sealed class StateKindToGlyphConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is VMStateKind kind ? kind switch
        {
            VMStateKind.Running => "✓",              // check
            VMStateKind.AwaitingPhoneUnlock => "\U0001F512", // lock
            VMStateKind.Installing => "⚙",           // gear
            VMStateKind.Failed => "⚠",               // warning
            _ => "\U0001F5A5",                            // server/screen
        } : "";
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

/// <summary>
/// Minimal interactive serial console over the QEMU chardev's loopback TCP
/// socket: a read loop raising Output, plus Send for line input. Debug-enabled
/// VMs only — a production VM has no serial device to connect to.
/// </summary>
public sealed class SerialConsoleSession : IDisposable
{
    private readonly TcpClient _tcp = new();
    private readonly CancellationTokenSource _cts = new();
    private NetworkStream? _stream;

    public event Action<string>? Output;

    public async Task ConnectAsync(int port)
    {
        try
        {
            await _tcp.ConnectAsync("127.0.0.1", port, _cts.Token);
            _stream = _tcp.GetStream();
            var buffer = new byte[4096];
            while (!_cts.IsCancellationRequested)
            {
                var n = await _stream.ReadAsync(buffer, _cts.Token);
                if (n == 0) break;
                Output?.Invoke(Encoding.UTF8.GetString(buffer, 0, n));
            }
        }
        catch (Exception e) when (!_cts.IsCancellationRequested)
        {
            Output?.Invoke($"\n[console disconnected: {e.Message}]\n");
        }
        catch { }
    }

    public void Send(string text)
    {
        try { _stream?.Write(Encoding.UTF8.GetBytes(text)); } catch { }
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _tcp.Dispose(); } catch { }
        _cts.Dispose();
    }
}
