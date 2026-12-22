using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using DqxClarity.Models;
using DqxClarity.Services;
using DqxClarity.ViewModels;

namespace DqxClarity.Views;

public partial class SettingsView : UserControl
{
    private SettingsViewModel? _vm;

    public event Func<Task>? BrowseFolderRequested;

    private const string NameOverridesHelpText =
        "This tab lets you override how Japanese player and MyTown names are displayed.\n\n" +
        "If you encounter a player or MyTown name that dqxclarity mistranslates or renders incorrectly, " +
        "you can map the original Japanese name to a custom display name here.\n\n" +
        "Player Names - overrides how player name strings appear.\n" +
        "Mytown Names - overrides how MyTown name strings appear.\n\n" +
        "Use the + button to add a row. Enter the original Japanese name in the first column " +
        "and the replacement name in the second column. Player names are limited to 10 characters each. " +
        "Use the x button to remove a row.\n\n" +
        "Click Save when done. Changes take effect on the next launch.";

    private const string DbHelpText =
        "dqxclarity caches every translation it produces into a local database so it doesn't have to re-translate the same text repeatedly.\n\n" +
        "If you encounter a bad translation or a string that breaks game functionality, you can remove it here instead of wiping your entire cache:\n\n" +
        "1. Click Read Database and select the dialog table from the dropdown.\n" +
        "2. Use the filter box to search for the offending text.\n" +
        "3. Check the box next to each row you want to remove.\n" +
        "4. Click Delete - the rows are removed and the database is saved immediately.\n\n" +
        "This lets you fix specific problem strings without losing the rest of your translation cache.\n\n" +
        "Note: only the dialog table supports row deletion. All other tables are for reference only and are automatically maintained by the dqxclarity team.";

    private const string GeneralConfigHelpText =
        "Nameplates\n" +
        "Translates the floating nameplates that appear above characters' heads from Japanese to English. " +
        "This only affects the in-world name display, not dialog boxes or menus. These are split into three separate " +
        "categories, so you can leave any of them untranslated:\n\n" +
        "Player Nameplates - nameplates of you and other players.\n" +
        "NPC Nameplates - nameplates of NPCs, AI party members, and fellow monsters.\n" +
        "Monster Nameplates - nameplates of monsters, including scoutable monsters.";

    private const string GeneralApiHelpText =
        "Translation Service\n" +
        "Choose the service used to machine-translate untranslated game dialog.\n\n" +
        "Services marked (free) use unofficial or self-hosted endpoints rather than a supported API. They're serviceable but may break or become rate-limited without notice. Services without this label use official APIs and are more stable.\n\n" +
        "API Key\n" +
        "Shown for services that require one. Paste your key here.\n\n" +
        "Validate Key\n" +
        "Sends a quick test request to confirm the key works. Available for DeepL and Google Translate.";

    private const string FreeApiWarningText =
        "You've chosen to use a free API.\n\n" +
        "These APIs are notoriously terrible, with poor translation quality and will often run into time outs, which may cause the game to lock up, for Japanese text to appear instead of English text, or both.\n\n" +
        "Please do not report any issues with translations if you are using one of these free APIs. Their reliability is not guaranteed and their inclusion as options here is mainly a courtesy.\n\n" +
        "If you've read and understand these caveats, please click OK.";

    private const string AdvancedConfigHelpText =
        "Community Logging\n" +
         "Records untranslated or unknown in-game strings to a local text file. " +
        "Enabling this helps the translation team identify missing strings - " +
        "if you report a missing translation, they may ask you to share this log file.\n\n" +
        "It's recommended to not turn this on unless asked, as game performance is affected while it is enabled.";

    private const string ClpkHelpText =
        "Custom CLPK files can be built from here. Select a ZIP containing the translation files you want your pack to use " +
        "and set the language code to have machine translated dialogue use that language. The Download URL is optional - " +
        "if your pack will have updates, enter a URL in the Download URL box where it will check for updates each time dqxclarity launches. " +
        "If you are hosting your own custom (server-side) translations, enter the URL to either a zip file directly " +
        "or a hosted repository in the Custom translations URL box. Note that the zip file or your repo must follow the same folder/file naming " +
        "scheme as the dqx-custom-translations repo to work properly. Only Github is supported as a host at this time.\n\n" +
        "The Additional Plugin Options require a plugin to function correctly which must be packaged in your CLPK file. " +
        "Do not change them if you are not using the plugin.";

    private const string LoggingHelpText =
        "Enable Debug Logging\n" +
        "Turns on verbose diagnostic output written to the log file. Leave this off during normal play " +
        "and enable it only when troubleshooting a problem or when a developer asks you to collect extra information.\n\n" +
        "Log Machine Translations\n" +
        "Logs machine translated dialogue to a text file. Useful if translation quality needs to be easily checked " +
        "when, for example, using a local LLM. This setting does not affect the already-existing functionality to " +
        "cache translations to a local database.\n\n" +
        "Open Log Folder\n" +
        "Opens the folder where dqxclarity stores its log files in your file explorer, " +
        "so you can quickly find and attach them when reporting issues.";

    private const string InstallationHelpText =
        "DQX Folder Path\n" +
        "The path to your DQX installation directory. dqxclarity needs this to find game executables " +
        "and DAT/IDX files for patching. Use the Browse button to select the folder - " +
        "it should be the DRAGON QUEST X folder inside your SquareEnix directory.";

    private const string LaunchHelpText =
        "Open DQX Launcher\n" +
        "Launches DQXBoot.exe - the standard DQX game client.\n\n" +
        "Open DQXConfig\n" +
        "Launches DQXConfig.exe, which lets you adjust in-game graphics and audio settings without opening the game itself.\n\n" +
        "Launch DQX Launcher with dqxclarity\n" +
        "When enabled, clicking Run will open the official DQX launcher alongside dqxclarity. " +
        "Useful if you want both to start together with a single click.\n\n" +
        "Log into DQX directly with dqxclarity\n" +
        "When enabled, clicking Run will use the account saved in the Accounts section below to log into DQX automatically, " +
        "bypassing the DQX launcher entirely. dqxclarity will start alongside the game.";

    private const string AccountsHelpText =
        "Accounts\n" +
        "Store your DQX login credentials here so dqxclarity can log you into the game automatically " +
        "when \"Log into DQX directly with dqxclarity\" is enabled.\n\n" +
        "Easy Play Accounts\n" +
        "Easy Play is a login method that does not require a Square Enix account. " +
        "These accounts exist only on your local computer and cannot be recovered if something happens to your machine.";

    private const string PatchHelpText =
        "Patch Launcher / Restore Launcher\n" +
        "Swaps the DQX launcher executable with an English-patched version, or restores the original Japanese file. " +
        "This only affects the launcher window's UI text and has no impact on gameplay.\n\n" +
        "Patch Config / Restore Config\n" +
        "Same as above but for DQXConfig.exe - patches or restores the configuration tool's interface text.\n\n" +
        "Add DragonHook / Remove DragonHook\n" +
        "Adds or removes the language pack loader (DragonHook) in your game folder. It stays in place until you remove it - " +
        "active language packs only load in-game while it's present.";

    public SettingsView()
    {
        InitializeComponent();
    }

    // ── Hover hints ──────────────────────────────────────────────────────

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        if (_vm == null) return;

        var source = e.Source as Control;
        while (source != null && source != this)
        {
            var tip = ToolTip.GetTip(source) as string;
            if (!string.IsNullOrEmpty(tip))
            {
                if (_vm.HintText != tip) _vm.HintText = tip;
                return;
            }
            source = source.Parent as Control;
        }
        if (!string.IsNullOrEmpty(_vm.HintText)) _vm.HintText = "";
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_vm != null) _vm.HintText = "";
    }

    // ── DataContext wiring ───────────────────────────────────────────────

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);

        if (DataContext is not SettingsViewModel vm) return;
        _vm = vm;

        // Populate translate service combo
        if (TranslateServiceCombo != null)
        {
            TranslateServiceCombo.Items.Clear();
            foreach (var opt in SettingsViewModel.TranslateServiceOptions.Where(o => o.Value == "none"))
                TranslateServiceCombo.Items.Add(new ComboBoxItem { Content = opt.Display, Tag = opt.Value });
            TranslateServiceCombo.Items.Add(new ComboBoxItem { Content = "─────────────", IsEnabled = false });
            foreach (var opt in SettingsViewModel.TranslateServiceOptions.Where(o => o.Value != "none" && !o.Display.Contains("(free)")))
                TranslateServiceCombo.Items.Add(new ComboBoxItem { Content = opt.Display, Tag = opt.Value });
            TranslateServiceCombo.Items.Add(new ComboBoxItem { Content = "─────────────", IsEnabled = false });
            foreach (var opt in SettingsViewModel.TranslateServiceOptions.Where(o => o.Display.Contains("(free)")))
                TranslateServiceCombo.Items.Add(new ComboBoxItem { Content = opt.Display, Tag = opt.Value });

            foreach (ComboBoxItem? item in TranslateServiceCombo.Items)
            {
                if (item?.Tag as string == vm.SelectedTranslateService?.Value)
                {
                    TranslateServiceCombo.SelectedItem = item;
                    break;
                }
            }
        }

        // Populate theme combo
        if (ThemeCombo != null)
        {
            ThemeCombo.Items.Clear();
            foreach (var (id, label) in ThemeService.DarkThemes)
                ThemeCombo.Items.Add(new ComboBoxItem { Content = label, Tag = id });
            ThemeCombo.Items.Add(new ComboBoxItem { Content = "──── Light ────", IsEnabled = false });
            foreach (var (id, label) in ThemeService.LightThemes)
                ThemeCombo.Items.Add(new ComboBoxItem { Content = label, Tag = id });

            // Select current theme
            foreach (ComboBoxItem? item in ThemeCombo.Items)
            {
                if (item?.Tag as string == vm.SelectedTheme)
                {
                    ThemeCombo.SelectedItem = item;
                    break;
                }
            }
        }

        // Set active tab and game sub-tab
        SwitchTab(vm.ActiveTab);
        SwitchGameSubTab(vm.GameSubTab);

        // Track property changes
        vm.PropertyChanged += (_, args) =>
        {
            switch (args.PropertyName)
            {
                case nameof(SettingsViewModel.ActiveTab):
                    SwitchTab(vm.ActiveTab);
                    break;
                case nameof(SettingsViewModel.GameSubTab):
                    SwitchGameSubTab(vm.GameSubTab);
                    break;
                case nameof(SettingsViewModel.Validating) when ValidateBtn != null:
                    ValidateBtn.Content = vm.Validating ? "Validating…" : "Validate Enabled Key";
                    break;
                case nameof(SettingsViewModel.DbLoading) when ReadDbBtn != null:
                    ReadDbBtn.Content = vm.DbLoading ? "Loading…" : "Read Database";
                    break;
                case nameof(SettingsViewModel.SelectedTheme):
                    RefreshTableColors();
                    break;
                case nameof(SettingsViewModel.DbColumns):
                    RebuildTable();
                    break;
                case nameof(SettingsViewModel.DbFilteredRows):
                    OnFilteredRowsChanged();
                    break;
            }
        };

    }

    private void SwitchTab(string tab)
    {
        if (PanelGeneral == null) return;
        // ScrollViewer hosts General, Advanced, and Game; hide it for full-height panels.
        var scrollable = tab is "general" or "advanced" or "game";
        if (TabScroll != null) TabScroll.IsVisible = scrollable;
        PanelGeneral.IsVisible   = tab == "general";
        PanelAdvanced.IsVisible  = tab == "advanced";
        PanelOverrides.IsVisible = tab == "nameoverrides";
        PanelDatabase.IsVisible  = tab == "database";
        PanelGame.IsVisible      = tab == "game";
        PanelLanguagePacks.IsVisible = tab == "languagepacks";
        PanelText2Clipboard.IsVisible = tab == "text2clipboard";
        UpdateTabStyles(tab);
    }

    private void UpdateTabStyles(string active)
    {
        foreach (var btn in new[] { TabGeneral, TabAdvanced, TabOverrides, TabDatabase, TabGame, TabLanguagePacks, TabText2Clipboard })
        {
            if (btn == null) continue;
            btn.Classes.Set("tab-active", btn.Tag as string == active);
        }
    }

    private void OnTabClick(object? sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string tag)
            _vm?.ActivateTabCommand.Execute(tag);
    }

    private void OnGameSubTabClick(object? sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string tag)
            _vm?.ActivateGameSubTabCommand.Execute(tag);
    }

    private void SwitchGameSubTab(string subTab)
    {
        if (PanelGameInstall == null) return;
        PanelGameInstall.IsVisible = subTab == "install";
        PanelGameLaunch.IsVisible  = subTab == "launch";
        UpdateGameSubTabStyles(subTab);
    }

    private void UpdateGameSubTabStyles(string active)
    {
        foreach (var btn in new[] { GameTabInstall, GameTabLaunch })
        {
            if (btn == null) continue;
            btn.Classes.Set("tab-active", btn.Tag as string == active);
        }
    }

    private async void OnTranslateServiceChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (sender is ComboBox combo && combo.SelectedItem is ComboBoxItem item
            && item.Tag is string value && _vm != null)
        {
            var previous = _vm.SelectedTranslateService;
            var selected = SettingsViewModel.TranslateServiceOptions
                .FirstOrDefault(o => o.Value == value);
            _vm.SelectedTranslateService = selected;

            // Warn when moving from a non-free service (including "None") to a
            // free one. Switching between free services doesn't re-warn, and
            // populating the combo from the saved setting never warns either:
            // there, `previous` is already the same free service.
            if (IsFreeService(selected) && !IsFreeService(previous)
                && TopLevel.GetTopLevel(this) is MainWindow win)
            {
                await win.ShowInfoAsync("Free API Warning", FreeApiWarningText);
            }
        }
    }

    // Free services are the ones whose display name carries "(free)" -- the
    // same marker the combo uses to group them under the second separator.
    private static bool IsFreeService(SettingsViewModel.TranslateServiceOption? option) =>
        option?.Display.Contains("(free)") == true;

    private void OnThemeSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (sender is ComboBox combo && combo.SelectedItem is ComboBoxItem item
            && item.Tag is string themeId && _vm != null)
        {
            _vm.SelectedTheme = themeId;
        }
    }

    private async void OnBrowseClick(object? sender, RoutedEventArgs e)
    {
        if (BrowseFolderRequested != null)
            await BrowseFolderRequested.Invoke();
    }

    private void OnDbTableSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (sender is ComboBox combo && combo.SelectedItem is string table)
            _ = _vm?.LoadDbTableCommand.ExecuteAsync(table);
    }

    // ── Virtual table ─────────────────────────────────────────────────────

    private const int MinRowHeight  = 26;
    private const int LineHeight    = 16;
    private const int RowVertPad    = 10;
    private const int CheckboxWidth = 30;
    private const int ColMinWidth   = 120;
    private const int Overscan      = 6;

    private int      _tableColWidth;
    private int      _tableColCount;
    private bool     _rebuildPending;
    private bool     _dialogMode;
    private int[]    _rowHeights = [];
    private double[] _rowOffsets = [];

    private readonly List<DbRow> _dbSelectedRows = [];

    // Re-applies theme brushes to already-rendered header and visible rows.
    // Called when the theme changes so colors update without a full rebuild.
    private void RefreshTableColors()
    {
        if (DbHeaderRow == null || DbCanvas == null || _vm == null) return;
        if (_tableColCount == 0) return;

        var mutedBrush = Application.Current?.Resources["AppMuted"] as IBrush ?? Brushes.Gray;
        foreach (var child in DbHeaderRow.Children)
        {
            if (child is TextBlock hdr)
                hdr.Foreground = mutedBrush;
        }

        RefreshVirtualRows();
    }

    // Full rebuild: re-creates header + resets canvas dimensions.
    // Called when the table changes (new table loaded).
    private void RebuildTable()
    {
        if (DbHeaderRow == null || DbCanvas == null || DbScroll == null || _vm == null) return;

        foreach (var r in _dbSelectedRows) r.Selected = false;
        _dbSelectedRows.Clear();
        UpdateDeleteButton();

        DbHeaderRow.ColumnDefinitions.Clear();
        DbHeaderRow.Children.Clear();
        DbCanvas.Children.Clear();

        var cols = _vm.DbColumns;
        _tableColCount = cols.Count;

        if (cols.Count == 0)
        {
            DbCanvas.Width  = 0;
            DbCanvas.Height = 0;
            return;
        }

        // Column width: fill viewport when possible, use minimum when too many columns
        var vpW = DbScroll.Bounds.Width;
        _tableColWidth = vpW > 10
            ? Math.Max(ColMinWidth, (int)(vpW - CheckboxWidth) / cols.Count)
            : ColMinWidth;
        var totalW = CheckboxWidth + cols.Count * _tableColWidth;

        // Header columns
        DbHeaderRow.ColumnDefinitions.Add(new ColumnDefinition(CheckboxWidth, GridUnitType.Pixel));
        var mutedBrush = Application.Current?.Resources["AppMuted"] as IBrush ?? Brushes.Gray;
        for (int i = 0; i < cols.Count; i++)
        {
            DbHeaderRow.ColumnDefinitions.Add(new ColumnDefinition(_tableColWidth, GridUnitType.Pixel));
            var hdr = new TextBlock
            {
                Text              = cols[i],
                FontSize          = 11,
                FontWeight        = FontWeight.SemiBold,
                Foreground        = mutedBrush,
                Padding           = new Thickness(6, 0),
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming      = TextTrimming.CharacterEllipsis,
            };
            Grid.SetColumn(hdr, i + 1);
            DbHeaderRow.Children.Add(hdr);
        }

        _dialogMode = _vm.DbSelectedTable is "dialog" or "quests" or "story_so_far" or "walkthrough";
        ComputeRowMetrics(_vm.DbFilteredRows);
        DbHeaderRow.Width = totalW;
        DbCanvas.Width    = totalW;
        DbCanvas.Height   = _rowOffsets.Length > 1 ? _rowOffsets[^1] : 0;

        if (DbScroll.Offset != default)
            DbScroll.Offset = new Vector(0, 0);

        if (vpW <= 10 && !_rebuildPending)
        {
            // Layout not yet done -schedule a rebuild after the first layout pass
            _rebuildPending = true;
            DbScroll.LayoutUpdated += OnDbScrollFirstLayout;
        }
        else
        {
            RefreshVirtualRows();
        }
    }

    private void OnDbScrollFirstLayout(object? sender, EventArgs e)
    {
        if (DbScroll == null || DbScroll.Bounds.Width <= 10) return;
        DbScroll.LayoutUpdated -= OnDbScrollFirstLayout;
        _rebuildPending = false;
        RebuildTable();
    }

    // Light update: only adjusts canvas height and re-renders visible rows.
    // Called when the filter changes (preserving columns / header).
    private void OnFilteredRowsChanged()
    {
        if (DbCanvas == null || DbScroll == null || _vm == null) return;
        if (_tableColCount == 0) return;

        foreach (var r in _dbSelectedRows) r.Selected = false;
        _dbSelectedRows.Clear();
        UpdateDeleteButton();

        ComputeRowMetrics(_vm.DbFilteredRows);
        DbCanvas.Height = _rowOffsets.Length > 1 ? _rowOffsets[^1] : 0;

        if (_rebuildPending) return;

        DbScroll.Offset = new Vector(DbScroll.Offset.X, 0);
        RefreshVirtualRows();
    }

    private void ComputeRowMetrics(IReadOnlyList<DbRow> rows)
    {
        _rowHeights = new int[rows.Count];
        _rowOffsets = new double[rows.Count + 1];
        _rowOffsets[0] = 0;
        for (int i = 0; i < rows.Count; i++)
        {
            var lineCount = rows[i].Values
                .Select(v => (v ?? "").Count(c => c == '\n') + 1)
                .DefaultIfEmpty(1).Max();
            _rowHeights[i]      = Math.Max(MinRowHeight, lineCount * LineHeight + RowVertPad);
            _rowOffsets[i + 1]  = _rowOffsets[i] + _rowHeights[i];
        }
    }

    // Binary search: returns the index of the last row whose top offset is <= y.
    private int BinarySearchOffset(double y)
    {
        int lo = 0, hi = _rowOffsets.Length - 1;
        while (lo < hi)
        {
            int mid = (lo + hi + 1) / 2;
            if (_rowOffsets[mid] <= y) lo = mid;
            else hi = mid - 1;
        }
        return lo;
    }

    // Renders only the rows currently visible in the viewport (+ overscan).
    private void RefreshVirtualRows()
    {
        if (DbCanvas == null || DbScroll == null || _vm == null) return;

        var rows = _vm.DbFilteredRows;
        DbCanvas.Children.Clear();

        if (rows.Count == 0 || _tableColCount == 0) return;

        var scrollY  = DbScroll.Offset.Y;
        var viewH    = Math.Max(DbScroll.Bounds.Height, 100.0);
        if (_rowOffsets.Length < 2) return;
        var first    = Math.Max(0,          BinarySearchOffset(scrollY) - Overscan);
        var last     = Math.Min(rows.Count, BinarySearchOffset(scrollY + viewH) + Overscan + 1);

        var textBrush   = Application.Current?.Resources["AppText"]   as IBrush ?? Brushes.White;
        var borderBrush = Application.Current?.Resources["AppBorder"] as IBrush ?? Brushes.Gray;
        var canvasW     = DbCanvas.Width;

        for (int i = first; i < last; i++)
        {
            var ctrl = MakeVirtualRow(rows[i], _rowHeights[i], textBrush, borderBrush, canvasW);
            Canvas.SetTop(ctrl, _rowOffsets[i]);
            DbCanvas.Children.Add(ctrl);
        }
    }

    private Control MakeVirtualRow(DbRow row, int rowHeight, IBrush textBrush, IBrush borderBrush, double width)
    {
        var grid = new Grid { Width = width, Height = rowHeight };
        grid.ColumnDefinitions.Add(new ColumnDefinition(CheckboxWidth, GridUnitType.Pixel));
        for (int i = 0; i < _tableColCount; i++)
            grid.ColumnDefinitions.Add(new ColumnDefinition(_tableColWidth, GridUnitType.Pixel));

        // Checkbox -top-aligned for multi-line dialog rows, centered for single-line rows
        var cb = new CheckBox
        {
            IsChecked           = row.Selected,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment   = _dialogMode ? VerticalAlignment.Top : VerticalAlignment.Center,
            Margin              = _dialogMode ? new Thickness(0, 5, 0, 0) : new Thickness(0),
            Padding             = new Thickness(0),
        };
        cb.IsCheckedChanged += (_, _) =>
        {
            row.Selected = cb.IsChecked == true;
            if (row.Selected)
            {
                if (!_dbSelectedRows.Contains(row)) _dbSelectedRows.Add(row);
            }
            else
            {
                _dbSelectedRows.Remove(row);
            }
            UpdateDeleteButton();
        };
        Grid.SetColumn(cb, 0);
        grid.Children.Add(cb);

        // Data cells
        for (int i = 0; i < _tableColCount; i++)
        {
            var text = i < row.Values.Count ? (row.Values[i] ?? "") : "";
            Control cell;
            if (_dialogMode)
            {
                cell = new SelectableTextBlock
                {
                    Text              = text,
                    FontSize          = 11,
                    Foreground        = textBrush,
                    Padding           = new Thickness(6, 4),
                    VerticalAlignment = VerticalAlignment.Top,
                    TextWrapping      = TextWrapping.Wrap,
                };
            }
            else
            {
                cell = new TextBlock
                {
                    Text              = text,
                    FontSize          = 11,
                    Foreground        = textBrush,
                    Padding           = new Thickness(6, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                    TextTrimming      = TextTrimming.CharacterEllipsis,
                };
            }
            Grid.SetColumn(cell, i + 1);
            grid.Children.Add(cell);
        }

        return new Border
        {
            BorderBrush     = borderBrush,
            BorderThickness = new Thickness(0, 0, 0, 1),
            Child           = grid,
        };
    }

    private void OnDbScrollChanged(object? sender, ScrollChangedEventArgs e)
    {
        // Keep header in sync horizontally
        if (DbHeaderScroll != null)
            DbHeaderScroll.Offset = new Vector(DbScroll?.Offset.X ?? 0, 0);

        RefreshVirtualRows();
    }

    private void UpdateDeleteButton()
    {
        if (DeleteBtn == null) return;
        var count = _dbSelectedRows.Count;
        DeleteBtn.IsEnabled = count > 0;
        DeleteBtn.Content   = count > 0 ? $"Delete ({count})" : "Delete";
    }

    private async void OnDeleteClick(object? sender, RoutedEventArgs e)
    {
        if (_vm == null || _dbSelectedRows.Count == 0) return;
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;

        foreach (var r in _vm.DbRows) r.Selected = false;
        foreach (var r in _dbSelectedRows) r.Selected = true;

        var ok = await win.ShowConfirmAsync("Delete rows", $"Delete {_dbSelectedRows.Count} selected row(s)?");
        if (ok)
        {
            _dbSelectedRows.Clear();
            await _vm.ConfirmDbDeleteCommand.ExecuteAsync(null);
        }
    }

    private async void OnPurgeClick(object? sender, RoutedEventArgs e)
    {
        if (_vm == null) return;
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;

        var ok = await win.ShowConfirmAsync("Purge database",
            $"This will delete the {_vm.TranslationLanguageLabel} rows from the dialog translation cache. " +
            "Cached translations in other languages are kept. Are you sure?");
        if (ok)
            await _vm.PurgeDialogCacheCommand.ExecuteAsync(null);
    }

    private async void OnLanguagePackActiveClick(object? sender, RoutedEventArgs e)
    {
        if (_vm == null) return;
        if (sender is CheckBox cb && cb.DataContext is LanguagePack pack)
        {
            await _vm.SetLanguagePackActive(pack, cb.IsChecked == true);
            cb.IsChecked = pack.IsActive;
        }
    }

    private async void OnLanguagePackUpdateClick(object? sender, RoutedEventArgs e)
    {
        if (_vm == null) return;
        if (sender is Button btn && btn.DataContext is LanguagePack pack)
            await _vm.DownloadLanguagePackUpdate(pack);
    }

    private void OnDownloadCatalogPackClick(object? sender, RoutedEventArgs e)
    {
        if (_vm == null) return;
        if (sender is Button btn && btn.DataContext is LanguagePackCatalogEntry entry)
            _vm.DownloadCatalogPackCommand.Execute(entry);
    }

    // ── Drag-to-reorder installed language packs ──────────────────────────
    private LanguagePack? _draggingPack;
    private bool _dragActive;
    private bool _dragMoved;

    private void OnLanguagePackHandlePressed(object? sender, PointerPressedEventArgs e)
    {
        if (LanguagePackList == null) return;
        if (sender is not Control handle || handle.DataContext is not LanguagePack pack) return;
        if (!e.GetCurrentPoint(handle).Properties.IsLeftButtonPressed) return;

        _draggingPack = pack;
        _dragActive   = true;
        _dragMoved    = false;

        // Capture on the stable ItemsControl rather than the row handle: reordering recycles the
        // dragged row's container, which would drop capture on the handle and end the drag after a
        // single swap. The ItemsControl persists across reorders, so the drag continues.
        e.Pointer.Capture(LanguagePackList);
        LanguagePackList.PointerMoved       += OnLanguagePackHandleMoved;
        LanguagePackList.PointerReleased    += OnLanguagePackHandleReleased;
        LanguagePackList.PointerCaptureLost += OnLanguagePackHandleCaptureLost;
        e.Handled = true;
    }

    private void OnLanguagePackHandleMoved(object? sender, PointerEventArgs e)
    {
        if (!_dragActive || _draggingPack == null || _vm == null) return;

        var target = HitTestLanguagePackRow(e.GetPosition(this));
        if (target == null || ReferenceEquals(target, _draggingPack)) return;

        var newIndex = _vm.LanguagePacks.IndexOf(target);
        if (newIndex < 0) return;

        // Cheap visual move only — persistence + Game\mods rebuild happen once on drop.
        if (_vm.MoveLanguagePack(_draggingPack, newIndex))
            _dragMoved = true;
    }

    private void OnLanguagePackHandleReleased(object? sender, PointerReleasedEventArgs e) =>
        EndLanguagePackDrag(sender as Control, e.Pointer);

    private void OnLanguagePackHandleCaptureLost(object? sender, PointerCaptureLostEventArgs e) =>
        EndLanguagePackDrag(sender as Control, null);

    private void EndLanguagePackDrag(Control? handle, IPointer? pointer)
    {
        var moved = _dragMoved;
        _dragActive   = false;
        _dragMoved    = false;
        _draggingPack = null;
        pointer?.Capture(null);
        if (handle != null)
        {
            handle.PointerMoved       -= OnLanguagePackHandleMoved;
            handle.PointerReleased    -= OnLanguagePackHandleReleased;
            handle.PointerCaptureLost -= OnLanguagePackHandleCaptureLost;
        }

        // Persist the final order and rebuild once, only if the order actually changed.
        if (moved) _ = _vm?.CommitLanguagePackOrderAsync();
    }

    // Finds the LanguagePack whose realized row Border contains the given point (in this control's coords).
    private LanguagePack? HitTestLanguagePackRow(Point point)
    {
        if (LanguagePackList == null) return null;

        LanguagePack? best = null;
        foreach (var pack in _vm?.LanguagePacks ?? Enumerable.Empty<LanguagePack>())
        {
            var container = LanguagePackList.ContainerFromItem(pack) as Control;
            if (container == null) continue;

            var topLeft = container.TranslatePoint(new Point(0, 0), this);
            if (topLeft == null) continue;

            var bounds = new Rect(topLeft.Value, container.Bounds.Size);
            if (point.Y >= bounds.Top && point.Y <= bounds.Bottom)
            {
                best = pack;
                break;
            }
        }
        return best;
    }

    private async void OnNameOverridesHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("About Name Overrides", NameOverridesHelpText);
    }

    private async void OnDbHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("About the Database tab", DbHelpText);
    }

    // ── Section help buttons ─────────────────────────────────────────────

    private async void OnGeneralConfigHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("Configuration", GeneralConfigHelpText);
    }

    private async void OnGeneralApiHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("API Settings", GeneralApiHelpText);
    }

    private async void OnAdvancedConfigHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("Configuration", AdvancedConfigHelpText);
    }

    private async void OnClpkHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("Build Clarity Language Pack (CLPK)", ClpkHelpText);
    }

    // Shows/hides the plugin-only options. The window keeps its size -- the tab
    // scrolls instead -- so when they open, scroll them into view.
    private void OnClpkPluginOptionsClick(object? sender, RoutedEventArgs e)
    {
        if (_vm == null) return;
        _vm.ShowClpkPluginOptions = !_vm.ShowClpkPluginOptions;
        if (!_vm.ShowClpkPluginOptions) return;

        // Re-measure the scroll area so its range includes the options, then
        // scroll down far enough to show them and the Build button below.
        TabScroll.InvalidateMeasure();
        Avalonia.Threading.Dispatcher.UIThread.Post(
            () => ClpkBuildButton.BringIntoView(),
            Avalonia.Threading.DispatcherPriority.Loaded);
    }

    private async void OnLoggingHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("Logging", LoggingHelpText);
    }

    private async void OnInstallationHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("Installation", InstallationHelpText);
    }

    private async void OnLaunchHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("Launch", LaunchHelpText);
    }

    private async void OnPatchHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("Patch", PatchHelpText);
    }

    private async void OnAccountsHelpClick(object? sender, RoutedEventArgs e)
    {
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;
        await win.ShowInfoAsync("Accounts", AccountsHelpText);
    }

    private void OnRefreshTapped(object? sender, TappedEventArgs e) =>
        _vm?.CheckMaintenanceCommand.Execute(null);

    // ── Sidebar footer ───────────────────────────────────────────────────

    private void OnAboutClick(object? sender, RoutedEventArgs e) =>
        (TopLevel.GetTopLevel(this) as MainWindow)?.OpenAbout();

    private void OnWikiClick(object? sender, RoutedEventArgs e) =>
        (TopLevel.GetTopLevel(this) as MainWindow)?.OpenWiki();

    private void OnSupportClick(object? sender, RoutedEventArgs e) =>
        (TopLevel.GetTopLevel(this) as MainWindow)?.OpenSupport();

    private async void OnUpdateClick(object? sender, RoutedEventArgs e)
    {
        if (_vm?.UpdateInfo == null) return;
        var win = TopLevel.GetTopLevel(this) as MainWindow;
        if (win == null) return;

        var confirmed = await win.ShowUpdateAsync(_vm.UpdateInfo);
        if (!confirmed) return;

        var progressDlg = new UpdateProgressDialog();
        win.ShowNonDismissableOverlay(progressDlg);

        var svc = new UpdateService();
        var progress = new Progress<(long received, long total)>(p =>
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                progressDlg.UpdateProgress(p.received, p.total)));

        try { await svc.RunUpdaterAsync(_vm.UpdateInfo.Version, progress); }
        catch { }

        // Only reached if update failed (success exits the process)
        win.DismissOverlay();
        await win.ShowInfoAsync("Update failed", "The update could not be completed. Please try again or download from GitHub manually.");
    }
}
