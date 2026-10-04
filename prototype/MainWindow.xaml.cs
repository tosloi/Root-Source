using System.Diagnostics;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;

namespace MinecraftScanner;

public partial class MainWindow : Window
{
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromMilliseconds(16) };
    private readonly Stopwatch elapsed = new();
    private double progress;

    public MainWindow()
    {
        InitializeComponent();
        timer.Tick += UpdateProgress;
        Closed += (_, _) => timer.Stop();
    }

    private void TogglePreview(object sender, RoutedEventArgs e)
    {
        if (timer.IsEnabled)
        {
            timer.Stop();
            elapsed.Stop();
            Heading.Text = "Preview stopped.";
            Status.Text = "No scan was performed.";
            DemoButton.Content = "Replay preview  →";
            return;
        }
        progress = 0;
        PaintProgress();
        Heading.Text = "Scan in progress.";
        Status.Text = "Simulating progress · no files are being read";
        DemoButton.Content = "Stop preview";
        elapsed.Restart();
        timer.Start();
    }

    private void UpdateProgress(object? sender, EventArgs e)
    {
        var time = Math.Clamp(elapsed.Elapsed.TotalSeconds / 8, 0, 1);
        progress = time * time * (3 - 2 * time);
        PaintProgress();
        if (time < 1) return;
        timer.Stop();
        elapsed.Stop();
        Heading.Text = "Preview complete.";
        Status.Text = "Real scan checks are not connected yet.";
        DemoButton.Content = "Replay preview  →";
    }

    private void PaintProgress()
    {
        Fill.Width = Track.ActualWidth * progress;
        Percentage.Text = $"{(int)Math.Floor(progress * 100)}%";
    }

    private void TrackSizeChanged(object sender, SizeChangedEventArgs e) => PaintProgress();
    private void DragWindow(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left && e.OriginalSource is not System.Windows.Controls.Button) DragMove();
    }
    private void MinimizeWindow(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void CloseWindow(object sender, RoutedEventArgs e) => Close();
}
