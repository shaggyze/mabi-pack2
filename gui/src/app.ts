import { invoke } from "./platform/invoke";
import { open, save, ask, message } from "./platform/dialog";
import { writeTextFile, writeFile } from "./platform/fs";
import { listen } from "./platform/event";
import { isTauri } from "./platform/isTauri";
import { locales as TRANSLATIONS } from "./locales";
import { sessionTime } from "./sessionLabel";
import { setupCommunityMods } from "./communityMods";
import type { PMGViewer, PmgGeometry } from "./pmgLoader";
import type { Mounted3d } from "./preview3d/panel";
import type { AssetHost } from "./preview3d/worldData";

interface JobEntry {
    id: number;
    type: "extract" | "pack" | "differ" | "merge" | "apply-mod" | "patch" | "mod-sync";
    input: string;
    output: string;
    key?: string;
    status: "pending" | "running" | "done" | "error";
    progress: number;
    log: string;
}

interface FileEntry {
    name: string;
    original_size: number;
    raw_size: number;
    offset: number;
    checksum: number;
    flags: number;
    key: number[];
}

/** Answer to a "target already exists" conflict in the List tab editor. */
type VfsConflictAction = "overwrite" | "newer" | "size" | "rename" | "skip";

/** prepare_mods_cache: the startup check of the game's uotiara_00001.it. */
interface ModsPrepareReport { loose_files: number; mods: number; up_to_date: boolean }

interface AggregateEntry extends FileEntry {
    source_archive: string;
    salt_used: string;
    entries_salt_used: string;
    iv0: number;
    h_off: number;
    mode: string;
}

/** Where a preview's bytes come from, captured when the preview was requested. */
interface PreviewSource {
    entry?: AggregateEntry;
    loosePath?: string;
}

interface ArchiveDetails {
    file_count: number;
    salt: string;
    iv0: number;
    header_offset: number;
}

interface PackListResponse {
    entries: AggregateEntry[];
    details: ArchiveDetails;
}

interface ThemeOverrides {
    bg_deep?: string;
    bg_sidebar?: string;
    bg_input?: string;
    bg_surface_color?: string;
    surface_opacity?: number;
    border_color?: string;
    border_opacity?: number;
    accent_cyan?: string;
    accent_blue?: string;
    text_primary?: string;
    text_muted?: string;
    font_family?: string;
    font_size?: number;
}

interface LauncherServer {
    id: string;
    name: string;
    login_ip: string;
    login_port: number;
    chat_ip?: string;
    chat_port?: number;
}

interface Config {
    theme: string;
    locale: string;
    log_level: string;
    associate_it: boolean;
    associate_pack: boolean;
    associate_it_full: boolean;
    startup_auto_extract: boolean;
    startup_auto_switch: boolean;
    salt_history: string[];
    last_key: string;
    region_key: string;
    suppress_admin_warning: boolean;
    auto_convert_png: boolean;
    auto_convert_dds: boolean;
    fetch_remote_salts: boolean;
    app_update_check: boolean;
    app_auto_update: boolean;
    mods_auto_update: boolean;
    launcher_auto_launch: boolean;
    launcher_auto_launch_all: boolean;
    launcher_minimize_on_launch: boolean;
    auto_convert_features: boolean;
    auto_convert_pmg: boolean;
    list_full_sequence: boolean;
    list_auto_expand: boolean;
    list_auto_select: "none" | "first" | "all";
    startup_path: string;
    pack_wrap_data: boolean;
    pack_wrap_mode: "ask" | "structure" | "data" | "none";
    write_salt: string;
    audio_autoplay: boolean;
    audio_loop: boolean;
    associate_dds: boolean;
    associate_pmg: boolean;
    associate_xmlcompiled: boolean;
    pack_v1_version: number;
    sequence_ignore_list: string[];
    theme_overrides: ThemeOverrides;
    custom_themes: Record<string, ThemeOverrides>;
    /** Sidebar collapsed state and divider sizes in px, kept across restarts. */
    ui_layout?: Record<string, number | boolean>;
    patcher_game_path: string;
    patcher_hyddwn_enabled: boolean;
    patcher_hyddwn_url: string;
    patcher_auto_update: boolean;
    patcher_check_on_start: boolean;
    patcher_focus_on_start: boolean;
    patcher_focus_while_patching: boolean;
    patcher_max_workers: number;
    patcher_run_elevated: boolean;
    /** Private servers for the Launcher tab's Server dropdown (official NA is implicit). */
    launcher_servers?: LauncherServer[];
    /** Selected launcher server id; empty = official Nexon servers. */
    launcher_server_id?: string;
    /** Wildcard paths (`*`, `?`) the patcher never touches — keeps local mods safe. */
    patcher_ignore_list?: string[];
    launch_use_nexon_launcher: boolean;
    launcher_show_time_logged_in: boolean;
    launcher_session_fallback: boolean;
    launch_cmd_override: string;
    pre_patch_cmd: string;
    post_patch_cmd: string;
    api_enabled: boolean;
    api_port: number;
    pre_launch_cmd: string;
    post_launch_cmd: string;
    parallel_ops: boolean;
    mod_remote_url: string;
    /** Nexon product id (advanced; default 10200). */
    product_id: number;
    /** Hide to the tray instead of exiting when the window is closed. */
    minimize_to_tray: boolean;
    /** Mirror the uotiara installer's mod checkboxes with website mods, both ways. */
    uotiara_sync: boolean;
    mod_install_data: boolean;
    mod_install_it: boolean;
    mod_install_pack: boolean;
    mod_install_mod_files: boolean;
}

/** `read_uotiara_install`: the installer's registry record and the latest release. */
interface UotiaraInfo {
    install: {
        version: string;
        game_version: number;
        install_source: string;
        uninstaller: string;
        mods: { id: number; name: string; installed: boolean }[];
    } | null;
    latest: string | null;
    latestUrl: string | null;
}

/** Hooks + update ignore list, stored in the config shared with the CLI/REST API. */
interface SharedConfig {
    ignore: string[];
    hooks: { before_patch?: string; after_patch?: string; before_launch?: string; after_launch?: string };
}

/** One item of the Nexon news feed (core launcher::news::NewsItem). */
interface NewsItem {
    id: number;
    category: string;
    title: string;
    summary: string;
    url: string;
    date: string;
    image: string;
    maintenance: boolean;
}

/** A file the patcher would update (core launcher::patch::NeedItem). */
interface NeedItem {
    path: string;
    size: number;
    local_size: number;
    reason: string;
}

/** One install from "Check all installs" (core FolderStatus + client_dir). */
interface InstallStatus {
    path: string;
    client_dir: string;
    local_hash: string | null;
    remote_hash: string | null;
    update_available: boolean | null;
    error?: string;
}

interface PreviewData {
    name: string;
    size: number;
    raw_size: number;
    offset: number;
    checksum: number;
    flags: number;
    file_type: string;
    content_text: string | null;
    content_image: string | null; // base64
    raw_bytes: number[];
    source: string;
    salt: string;
    full_preview_size: number;
    truncated: boolean;
    pmg_geometry?: PmgGeometry | null;
    rgn_data?: RgnData | null;
}

interface RgnData {
    version: number;
    region_id: number;
    area_count: number;
    width: number;
    height: number;
    heights: number[];   // normalized 0.0–1.0, row-major
}

/** One package from the website's Mods catalog (https://shaggyze.website/mabipatcher/mods). */
interface WebMod {
    id: number;
    name: string;
    category?: string;
    version?: string;
    author?: string;
    description?: string;
    files?: number;
    hasDelete?: boolean;
    tags?: string[];
    /** Catalog package: uotiara (data mods) or uiscias (Uiscia's mods). */
    package?: string;
    /** Latest catalog revision id (`/api/mods/catalog`); null/absent = archived. */
    revision?: string | null;
    /** Every revision, newest first. */
    versions?: WebModVersion[];
}

/** One revision of a website mod. `commit` + `fileList` let the exe build it from
 *  GitHub without a website account (revisions that delete files need the site). */
interface WebModVersion {
    id: string;
    version: string;
    files: number;
    hasDelete: boolean;
    commit?: string | null;
    fileList?: { path: string; action: string; sha256: string }[];
}

/** The website's Mods page. Older configs store it as the catalog URL. */
/** One installed .mod file as returned by list_mod_files. */
interface LocalMod {
    file: string;
    name: string;
    version?: string;
    author?: string;
    description?: string;
    tags?: string[];
    file_count: number;
    is_public: boolean;
    error?: string;
    mod_type: string;
    memory_patch_count: number;
    enabled: boolean;
    items: Array<{ kind: string; name: string; enabled: boolean; category?: string; description?: string }>;
}

/** One collapsible group of installed website mods on the Mods tab. */
interface ModGroupState {
    key: string;
    details: HTMLDetailsElement;
    body: HTMLDivElement;
    count: HTMLElement;
    sw: HTMLInputElement;
    empty: HTMLElement;
    items: LocalMod[];
    rows: Map<string, { el: HTMLDetailsElement; sw: HTMLInputElement }>;
    busy: boolean;
    refresh: () => void;
}

const DEFAULT_MOD_CATALOG_URL = "https://shaggyze.website/mabipatcher/mods";
/** The website's versioned catalog (JSON): mods with every revision. */
const SITE_MOD_CATALOG_API = "https://shaggyze.website/api/mods/catalog";
const SITE_HOME = "https://shaggyze.website/mabipatcher/";
/** Signed-in website account (subset of `/api/auth/me`). */
interface SiteAccount { username: string; displayName?: string; }

/** Build a DOM element with a class and plain-text content (never innerHTML for mod metadata). */
function elText<K extends keyof HTMLElementTagNameMap>(tag: K, cls: string, text?: string): HTMLElementTagNameMap[K] {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
}

class App {
    /** Value of the "New profile…" entry in the Launcher page profile dropdown. */
    static readonly NEW_PROFILE_OPTION = "__new_profile__";
    private config: Config = {
        theme: "sky-dark",
        locale: "en",
        log_level: "info",
        associate_it: true,
        associate_pack: false,
        associate_it_full: false,
        startup_auto_extract: true,
        startup_auto_switch: true,
        salt_history: ["})wWb4?-sVGHNoPKpc"],
        last_key: "@6QeTuOaDgJlZcBm#9",
        region_key: "data.it",
        suppress_admin_warning: false,
        auto_convert_png: false,
        auto_convert_dds: false,
        fetch_remote_salts: true,
        app_update_check: true,
        app_auto_update: false,
        mods_auto_update: false,
        launcher_auto_launch: false,
        launcher_auto_launch_all: false,
        launcher_minimize_on_launch: false,
        auto_convert_features: false,
        auto_convert_pmg: false,
        list_full_sequence: false,
        list_auto_expand: true,
        list_auto_select: "none",
        startup_path: "",
        pack_wrap_data: true,
        pack_wrap_mode: "ask",
        write_salt: "})wWb4?-sVGHNoPKpc",
        audio_autoplay: false,
        audio_loop: false,
        associate_dds: false,
        associate_pmg: false,
        associate_xmlcompiled: false,
        pack_v1_version: 999,
        sequence_ignore_list: [],
        theme_overrides: {},
        custom_themes: {},
        patcher_game_path: "",
        patcher_hyddwn_enabled: false,
        patcher_hyddwn_url: "http://127.0.0.1:11000",
        patcher_auto_update: false,
        patcher_check_on_start: true,
        patcher_focus_on_start: false,
        patcher_focus_while_patching: true,
        patcher_run_elevated: false,
        patcher_ignore_list: [],
        patcher_max_workers: 10,
        launch_use_nexon_launcher: false,
        launcher_show_time_logged_in: true,
        launcher_session_fallback: false,
        launch_cmd_override: "",
        pre_patch_cmd: "",
        post_patch_cmd: "",
        api_enabled: false,
        api_port: 7331,
        pre_launch_cmd: "",
        post_launch_cmd: "",
        parallel_ops: true,
        mod_remote_url: "",
        product_id: 10200,
        minimize_to_tray: false,
        uotiara_sync: true,
        mod_install_data: false,
        mod_install_it: true,
        mod_install_pack: false,
        mod_install_mod_files: true,
    };
    private sharedConfig: SharedConfig = { ignore: [], hooks: {} };
    /** Settles once the active profile's stored session has been restored (or not). */
    private profilesReady: Promise<void> = Promise.resolve();
    /** The Jobs entry of the patch that is running, if any. */
    private patchJob: JobEntry | null = null;
    private sharedConfigLoaded: Promise<void> | null = null;
    private patchPaused = false;
    /** A patch or file scan is running (backend allows only one at a time). */
    private patchBusy = false;
    private patchBusyOwner = 0;
    private patchBusySeq = 0;
    /** The running job is a file scan (Stop cancels the scan, not a patch). */
    private scanRunning = false;

    private loadedEntries: AggregateEntry[] = [];
    private selectedEntry: AggregateEntry | null = null;
    private pmgViewer?: PMGViewer;
    private viewer3d?: Mounted3d;
    private previewGen = 0;
    private selectGen = 0;
    private textureIndex?: Map<string, AggregateEntry[]>;
    private textureIndexSource?: AggregateEntry[];
    private currentArchive: string = "";
    private engineSalts: string[] = [];
    private previewCache = new Map<string, PreviewData>();
    private _taskStartTime: number | null = null;
    private _audioBlobUrl: string = "";
    private _activePreviewContainer: string = "preview-visual";
    private _mmlAudioCtx: AudioContext | null = null;
    private _mmlStopFlag: boolean = false;
    private modBrowserMode: 'local' | 'remote' = 'local';
    /** Website mod catalog (fetched once per session via fetch_web_mods_catalog). */
    private webModCatalog: WebMod[] | null = null;
    private webModsInstalled = new Set<number>();
    /** uotiara installer record (registry), read when the Online view loads. */
    private uotiara: UotiaraInfo | null = null;
    private uotiaraSyncing = false;
    /** Website account (shared cookie with the Browser tab); null = signed out. */
    private siteAccount: SiteAccount | null = null;
    /** The account's saved picks: mod id → catalog revision id. */
    private siteSelections: Record<string, string> = {};
    /** Installed website mods: id → revision recorded at install (installed_web_mods_info). */
    private webModRevisions = new Map<number, string | null>();
    private siteSyncing = false;
    /** Browser tab: webview created, and the address-bar poll timer. */
    private browserOpened = false;
    private scriptsOpen = false;
    private scriptsData: { id: string; name: string; version: string; description: string; enabled: boolean; active: boolean;
        menu: { token: string; script: string; id: number; caption: string }[]; error?: string | null }[] = [];
    private browserPoll: number | undefined;
    private lastSiteCheck = 0;
    /** App version from the exe (get_app_version); fills {version} in locale strings. */
    private appVersion: string = "";

    private previewKey(e: AggregateEntry) { return `${e.source_archive}::${e.name}`; }
    
    constructor() {
        this.boot();
    }

    private setupSaltCombo(prefix: string) {
        const btn = document.getElementById(`btn-salt-history-${prefix}`);
        const list = document.getElementById(`salt-list-${prefix}`);

        btn?.addEventListener("click", async (e) => {
            e.stopPropagation();
            if (list) {
                const isHidden = list.style.display === "none";
                // Close others
                document.querySelectorAll(".salt-list-wrapper").forEach(el => (el as HTMLElement).style.display = "none");
                
                list.style.display = isHidden ? "block" : "none";
                if (isHidden) await this.renderSaltHistory(prefix);
            }
        });

        document.addEventListener("click", () => {
            if (list) list.style.display = "none";
        });
    }

    private async renderSaltHistory(onlyPrefix?: string) {
        const prefixes = onlyPrefix ? [onlyPrefix] : ["extract", "pack", "differ"];
        
        // Ensure we have engine salts cached
        if (this.engineSalts.length === 0) {
            try {
                this.engineSalts = await invoke("get_all_salts") as string[];
            } catch (err) {
                this.engineSalts = ["})wWb4?-sVGHNoPKpc", "@6QeTuOaDgJlZcBm#9", "CuAVPMZx:E96:(Rxdw"];
            }
        }
        
        const SUGGESTED = ["@6QeTuOaDgJlZcBm#9", "})wWb4?-sVGHNoPKpc"];
        const userHistory = (this.config.salt_history || []).map(s => s.trim());
        const rest = Array.from(new Set([...userHistory, ...this.engineSalts])).filter(s => s.length > 0 && !SUGGESTED.includes(s));
        const combined = [...SUGGESTED, ...rest].slice(0, 100);

        prefixes.forEach(prefix => {
            const list = document.getElementById(`salt-list-${prefix}`);
            if (!list) return;
            
            // Optimization: Use a fragment for faster DOM updates
            const fragment = document.createDocumentFragment();
            combined.forEach(salt => {
                const item = document.createElement("div");
                item.className = "salt-item";
                
                const val = document.createElement("span");
                val.textContent = salt;
                val.className = "salt-text";
                val.onclick = () => {
                    const input = document.getElementById(`${prefix}-key`) as HTMLInputElement;
                    if (input) input.value = salt;
                    list.style.display = "none";
                };

                if (SUGGESTED.includes(salt)) {
                    const tag = document.createElement("span");
                    tag.textContent = salt === SUGGESTED[0] ? this.t("tag_extract") : this.t("tag_pack");
                    tag.style.cssText = "font-size:10px;color:var(--accent-cyan);border:1px solid var(--accent-cyan);border-radius:3px;padding:0 3px;margin-left:4px;opacity:0.7";
                    item.appendChild(val);
                    item.appendChild(tag);
                } else if (userHistory.includes(salt.trim())) {
                    const del = document.createElement("span");
                    del.textContent = "×";
                    del.className = "delete-btn";
                    del.onclick = (e) => {
                        e.stopPropagation();
                        this.config.salt_history = this.config.salt_history.filter(s => s.trim() !== salt.trim());
                        this.saveConfig();
                        this.renderSaltHistory(prefix);
                    };
                    item.appendChild(val);
                    item.appendChild(del);
                } else {
                    val.style.color = "var(--text-muted)";
                    item.appendChild(val);
                }
                fragment.appendChild(item);
            });
            
            list.innerHTML = "";
            list.appendChild(fragment);
        });
    }

    private async boot() {
        // 1. System Language Detection (Fallback)
        const sysLang = navigator.language.toLowerCase();
        let detectedLocale = "en";
        if (sysLang.startsWith("zh")) detectedLocale = "tw";
        else if (sysLang.startsWith("ja")) detectedLocale = "ja";
        else if (sysLang.startsWith("ko")) detectedLocale = "ko";
        this.config.locale = detectedLocale;

        // Load Saved Config (Overwrites detected)
        try {
            const saved = await invoke("get_config") as any;
            if (saved) {
                for (const key of Object.keys(saved)) {
                    if (saved[key] !== null && saved[key] !== "" && saved[key] !== undefined) {
                        (this.config as any)[key] = saved[key];
                    }
                }
            }
        } catch (e) { console.error("Failed to load config", e); this.log(this.t("log_config_load_failed", [String(e)]), "error"); }

        // Pack the loose uotiara files now, so the first apply only copies entries.
        if (isTauri() && this.config.patcher_game_path) {
            this.modsPrepared = invoke<ModsPrepareReport | null>("prepare_mods_cache", { gamePath: this.config.patcher_game_path })
                .catch(e => { console.warn("prepare_mods_cache", e); this.log(this.t("log_mods_prepare_failed", [String(e)]), "warn"); return null; });
        }

        // Pre-fetch all engine salts in the background
        invoke("get_all_salts").then((s) => {
            this.engineSalts = s as string[];
            this.log(`[BOOT] Loaded ${this.engineSalts.length} engine salts.`);
        }).catch(err => {
            console.error("Failed to fetch salts", err);
            this.log(this.t("log_salts_fetch_failed", [String(err)]), "warn");
            this.engineSalts = ["})wWb4?-sVGHNoPKpc", "@6QeTuOaDgJlZcBm#9", "CuAVPMZx:E96:(Rxdw"];
        });

        // The backend merges the online salt list after startup; pick it up.
        listen("salts-updated", async () => {
            try {
                this.engineSalts = await invoke("get_all_salts") as string[];
                this.log(this.t("log_salts_remote_merged", [String(this.engineSalts.length)]));
            } catch (e) { console.error("Failed to refresh salts", e); this.log(this.t("log_salts_refresh_failed", [String(e)]), "warn"); }
        });

        // 3. Apply Theme Immediately
        this.applyTheme();

        // The window starts hidden (tauri.conf.json), so it first appears in the
        // saved theme. A self-update restarts before it ever shows.
        let started = false;
        const start = () => {
            if (started) return;
            started = true;
            invoke("reveal_main_window", { background: this.themeBackground() }).catch(() => {});
            // 4. Initialize rest
            this.init();
        };
        if (isTauri() && this.config.app_update_check && this.config.app_auto_update) {
            // A download still running after 12 s shows the window; the restart replaces it.
            const late = window.setTimeout(() => { this.selfUpdateChecked = true; start(); }, 12000);
            const restarting = await this.startupSelfUpdate();
            window.clearTimeout(late);
            if (restarting) {
                // The new exe starts 1.5 s after the swap; this one shows only if that fails.
                window.setTimeout(start, 10000);
                return;
            }
            if (restarting === false) this.selfUpdateChecked = true;
        }
        start();
    }

    private async init() {
        // Register the Tauri event listeners (log, progress, drag-drop, open-file) first,
        // and isolate every other setup step, so one broken section can't leave the
        // window deaf to dropped files.
        this.setupEventListen();
        // The version comes from the exe, so index.html and locales.ts never hold it.
        try { this.appVersion = await invoke("get_app_version") as string; } catch (_) {}
        this.applyVersionLabels();
        const steps: Array<[string, () => void]> = [
            ["translateUI", () => this.translateUI()],
            ["syncSettingsUI", () => this.syncSettingsUI()],
            ["initTooltip", () => this.initTooltip()],
            ["setupNavigation", () => this.setupNavigation()],
            ["setupBrowser", () => this.setupBrowser()],
            ["setupSiteAccount", () => this.setupSiteAccount()],
            ["setupDashboard", () => this.setupDashboard()],
            ["setupJobQueue", () => this.setupJobQueue()],
            ["setupVfsEditing", () => this.setupVfsEditing()],
            ["setupLauncher", () => this.setupLauncher()],
            ["setupFeaturesEditor", () => this.setupFeaturesEditor()],
            ["setupThemeCustomizer", () => this.setupThemeCustomizer()],
            ["setupPatcherTab", () => this.setupPatcherTab()],
            ["setupResizableList", () => this.setupResizableList()],
            ["setupResizableConsole", () => this.setupResizableConsole()],
            ["setupMenuButtons", () => this.setupMenuButtons()],
            ["setup3dPreviewResize", () => this.setup3dPreviewResize()],
            ["setupForms", () => this.setupForms()],
            ["setupNews", () => this.setupNews()],
            ["setupDatabaseTab", () => this.setupDatabaseTab()],
            ["setupAppUpdate", () => this.setupAppUpdate()],
            ["applyUrlParams", () => this.applyUrlParams()],
        ];
        for (const [name, step] of steps) {
            try { step(); } catch (e) { console.error(`[INIT] ${name} failed`, e); this.log(`[INIT] ${name} failed: ${e}`, "error"); }
        }

        // Flush any log messages that were emitted before the JS listener was ready
        invoke("drain_log_buffer").then((entries) => {
            for (const [message, level] of entries as [string, string][]) {
                this.log(message, level, true);
            }
        }).catch(() => {});

        // Handle initial file if opened via explorer
        const initial = await invoke("get_initial_file") as { path: string, full_sequence: boolean } | null;
        if (initial && initial.path) {
            const lp = initial.path.toLowerCase();
            const isLoose = lp.endsWith(".dds") || lp.endsWith(".pmg") || lp.endsWith(".compiled");
            if (isLoose) {
                await this.openLooseFile(initial.path);
            } else {
                (document.getElementById("list-input") as HTMLInputElement).value = initial.path;
                (document.getElementById("extract-input") as HTMLInputElement).value = initial.path;
                this.handlePathAutoFill("extract-input", initial.path);
                if (this.config.startup_auto_extract) {
                    this.runList(initial.full_sequence);
                }
                if (this.config.startup_auto_switch) {
                    document.querySelector('.nav-item[data-tab="list"]')?.dispatchEvent(new Event('click'));
                }
            }
        }

        if (navigator.platform.toLowerCase().includes("win")) {
            const isAdmin: boolean = await invoke("is_ran_as_admin");
            if (this.config.patcher_run_elevated && !isAdmin) {
                await invoke("request_elevation");
                return;
            }
            if (!this.config.suppress_admin_warning) {
                if (!isAdmin) {
                    const confirmed = await ask(this.t("adminReq"), { title: this.t("adminTitle"), kind: "warning" });
                    if (confirmed) {
                        await invoke("request_elevation");
                    } else {
                        this.config.suppress_admin_warning = true;
                        await this.saveConfig();
                    }
                }
            }
        }

        if (this.config.patcher_focus_on_start) {
            document.querySelector('.nav-item[data-tab="patcher"]')?.dispatchEvent(new Event('click'));
        }

        this.restoreActivity();
        this.log(this.t("engineInit"), "success");
        void this.updateLaunchAllVisibility();
        this.runStartupChain();
    }

    /** Startup chain, each step behind its own setting: self-update, website mods,
     *  game files, then launch. An "already current" step skips to the next one. */
    private async runStartupChain() {
        // A self-update restarts into the new exe, which runs the chain again.
        if (this.config.app_update_check && !this.selfUpdateChecked && await this.checkAppUpdate(true)) return;
        if (this.config.mods_auto_update) await this.startupModsUpdate();
        const gameReady = await this.startupGameUpdate();
        // Updated mods rebuild uotiara_00001.it on a 3 s timer; the game starts after it.
        await this.communityFirstSync.catch(() => {});
        // A uotiara update or a mod added outside the app leaves the game's archive
        // behind its files; rebuild it before the launch.
        // Checked again after the boot check: a sync or mod update may have rebuilt it
        // since. Without mods the uotiara installer's own archive stays as it is.
        let prep = await this.modsPrepared;
        if (prep && !prep.up_to_date && this.applyModsTimer === undefined) {
            await this.applyModsLast;
            prep = await invoke<ModsPrepareReport | null>("prepare_mods_cache", { gamePath: this.config.patcher_game_path }).catch(() => prep);
        }
        if (prep && !prep.up_to_date && prep.mods > 0) {
            this.log(this.t("log_mods_stale", [String(prep.mods)]), "info");
            this.scheduleApplyMods();
        } else if (prep && prep.loose_files + prep.mods > 0) {
            this.log(this.t("log_mods_current", [String(prep.mods)]), "info");
        }
        await this.flushApplyMods();
        if (!this.config.launcher_auto_launch) return;
        if (!gameReady) {
            // The game check could not finish (usually an expired sign-in, or the manifest
            // server was unreachable). Skipping the launch left autostart doing nothing at
            // all; launch anyway and let the launch/login path sort it out.
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_autolaunch_check_failed")}`, "warn");
        }
        await this.profilesReady;
        this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_autolaunch")}`, "info");
        // Launch All also needs an enabled multi-client mod; otherwise fall back to a single launch.
        const canMulti = this.config.launcher_auto_launch_all && await this.modsSupportMulticlient();
        await (canMulti ? this.launcherDoLaunchAll() : this.launcherDoLaunch());
    }

    /** Startup mods step: when signed in to the website, install the account's
     *  selections first (missing or on another revision); then reinstall each
     *  other installed website mod whose catalog revision differs from the one
     *  recorded at install. */
    private async startupModsUpdate() {
        try {
            window.clearTimeout(this.applyModsTimer);
            this.applyModsTimer = undefined;
            await this.refreshSiteAccount();
            const synced = this.siteAccount ? await this.syncSiteSelections(true) : 0;
            const installed = await invoke("installed_web_mods_info") as { id: number; format: string; version: string | null }[];
            if (installed.length === 0) {
                if (synced > 0) this.scheduleApplyMods();
                return;
            }
            const catalog = new Map((await this.loadWebModCatalog()).map(m => [m.id, m]));
            const stale = installed.flatMap(i => {
                const m = catalog.get(i.id);
                // An account pick pins its revision; syncSiteSelections handled those.
                if (!m?.revision || this.siteSelections[String(i.id)]) return [];
                return m.revision !== i.version ? [{ mod: m, format: i.format }] : [];
            });
            if (stale.length === 0) {
                if (synced > 0) this.scheduleApplyMods();
                this.log(this.t("log_mods_autoupdate_skip"), "info");
                return;
            }
            this.log(this.t("log_mods_autoupdate_updating", [String(stale.length)]), "info");
            let updated = 0;
            await this.runModSyncPool("Mod Update", stale, ({ mod }) => mod.name, async ({ mod, format }) => {
                try {
                    await this.installWebMod(mod, format, mod.revision ?? null, false, false, false);
                    updated++;
                } catch (e) {
                    this.log(this.t("log_mods_install_failed", [String(e)]), "error");
                }
            });
            this.renderUotiaraStatus();
            if (synced + updated > 0) this.scheduleApplyMods();
            this.log(this.t("log_mods_autoupdate_done", [String(updated), String(stale.length)]), updated === stale.length ? "success" : "warn");
            await this.refreshInstalledWebMods();
        } catch (e) {
            this.log(this.t("log_mods_autoupdate_failed", [String(e)]), "warn");
        }
    }

    private t(key: string, args: string[] = []): string {
        const lang = this.config.locale || "en";
        let text = TRANSLATIONS[lang]?.[key] || TRANSLATIONS["en"]?.[key] || key;
        args.forEach((val, i) => {
            text = text.replace(`{${i}}`, val);
        });
        if (text.includes("{version}")) text = text.split("{version}").join(this.appVersion);
        return text;
    }

    /** Window title and sidebar tag show the exe's version. */
    private applyVersionLabels() {
        document.title = this.t("title");
        const tag = document.getElementById("version-tag");
        if (tag) tag.textContent = this.appVersion ? `v${this.appVersion}` : "";
    }

    private translateUI() {
        const ids = [
            "tab_dashboard", "tab_extract", "tab_pack", "tab_list", "tab_differ", "tab_settings",
            "label_archive", "label_target", "label_salt", "label_filters", "label_source", "label_output", "label_pack_salt",
            "label_pack_template", "label_pack_template_help", "label_pack_entries_salt", "label_pack_encrypt_files",
            "label_original", "label_modified", "label_out_patch", "label_differ_salt", "set_visuals", "label_lang", "label_theme",
            "label_region_key", "label_region_key_read", "label_region_key_write", "set_startup", "label_startup_extract", "label_startup_switch",
            "set_shell", "label_assoc_it", "label_assoc_pack", "label_settings_assoc_it_full",
            "label_assoc_dds", "label_assoc_pmg", "label_assoc_xmlcompiled",
            "set_pack_opts", "label_pack_v1_version",
            "set_engine", "label_log", "label_compress_fmts", "label_iv",
            "btn_unpack", "btn_create", "btn_diff", "btn_admin", "btn_wipe", "logs", "label-list-full-sequence",
            "label_list_auto_expand", "label_list_auto_select",
            "label_select_none", "label_select_first", "label_select_all",
            "ready", "set_conversion",
            "extractSelected", "extractAll", "ctxConvIt", "ctxConvPack",
            "preview_tab_visual", "preview_tab_hex", "preview_tab_details",
            "label_settings_auto_png", "label_settings_auto_dds",
            "label_audio_autoplay", "label_audio_autoplay_inline", "label_audio_loop",
            "ctx_extract", "ctx_copy_name", "ctx_copy_key", "ctx_conv_png", "ctx_conv_dds",
            "ctx_conv_xml", "ctx_conv_obj", "ctx_rename", "ctx_delete",
            "btn_wipe_assoc", "btn_open_config_dir", "btn_reset_config",
            "dash_mods_title", "lbl_cpu", "lbl_mem",
            "label_hyddwn_enable",
            "label_patcher_server_url",
            "recentActivity", "noActivity",
        ];
        ids.forEach(id => {
            document.querySelectorAll<HTMLElement>(`[id="${id}"]`).forEach(el => {
                el.textContent = this.t(id);
            });
        });

        // Translate any element with data-i18n attribute
        document.querySelectorAll<HTMLElement>("[data-i18n]").forEach(el => {
            const key = el.dataset.i18n!;
            const val = this.t(key);
            if (val && val !== key) el.textContent = val;
        });

        // Translate placeholder attributes
        document.querySelectorAll<HTMLElement>("[data-i18n-placeholder]").forEach(el => {
            const key = (el as any).dataset.i18nPlaceholder as string;
            const val = this.t(key);
            if (val && val !== key) (el as HTMLInputElement).placeholder = val;
        });

        // Translate <optgroup label> attributes
        document.querySelectorAll<HTMLOptGroupElement>("optgroup[data-i18n-label]").forEach(el => {
            const key = el.dataset.i18nLabel!;
            const val = this.t(key);
            if (val && val !== key) el.label = val;
        });

        // Tray menu labels live in Rust; hand them the translated text.
        invoke("set_tray_labels", { show: this.t("tray_show"), quit: this.t("tray_quit") }).catch(() => {});

        // Pause/Resume reflects the current state, not the static label
        const pauseBtn = document.getElementById("btn-patcher-pause");
        if (pauseBtn) pauseBtn.textContent = this.t(this.patchPaused ? "patcher_resume" : "patcher_pause");

        // Empty file tree placeholder
        const treeEmpty = document.getElementById("file-tree-empty");
        if (treeEmpty) treeEmpty.textContent = this.t("tree_empty");

        // Main title
        const mainTitle = document.getElementById("main-title");
        if (mainTitle) mainTitle.textContent = this.t("title");
        this.applyVersionLabels();
        this.updateModsProfileTarget();

        // Run buttons whose IDs don't match locale keys
        const runBtnMap: [string, string][] = [
            ["extract-run", "btn_unpack"],
            ["pack-run", "btn_create"],
            ["differ-run", "btn_diff"],
            ["btn-patcher-verify", "label_patcher_verify"],
            ["btn-patcher-repair", "label_patcher_repair"],
            ["btn-patcher-update", "label_patcher_download_updates"],
            ["btn-patcher-browse", "label_patcher_browse"],
        ];
        runBtnMap.forEach(([id, key]) => {
            const el = document.getElementById(id);
            if (el) el.textContent = this.t(key);
        });

        // Translate span elements with -text suffix IDs (launcher/features/jobs tabs)
        const textMap: [string, string][] = [
            ["launcher-title-text", "launcher_title"],
            ["btn-launcher-login-text", "btn_launcher_login_nexon"],
            ["btn-launcher-logout-text", "btn_launcher_logout"],
            ["btn-launcher-import-session-text", "btn_launcher_import_session"],
            ["btn-launcher-launch-text", "btn_launcher_launch"],
            ["features-title-text", "features_title"],
            ["features-archive-label-text", "features_archive_label"],
            ["features-key-label-text", "features_key_label"],
            ["btn-features-load-text", "btn_features_load"],
            ["btn-features-save-text", "btn_features_save"],
            ["features-servers-header-text", "features_servers_header"],
            ["features-list-header-text", "features_list_header"],
            ["jobs-title-text", "jobs_title"],
            ["jobs-list-header-text", "jobs_list_header"],
        ];
        textMap.forEach(([elemId, key]) => {
            const el = document.getElementById(elemId);
            if (el) el.textContent = this.t(key);
        });

        // Server dropdown labels and the launcher title/status follow the language too.
        this.renderServers();
        this.applyServerToUI();
        this.syncLauncherLoginButton();

        // Browse buttons
        document.querySelectorAll<HTMLElement>('[data-tooltip="tooltip_browse"]').forEach(el => {
            el.textContent = this.t("browse");
        });

        // Log level option labels
        const logSel = document.getElementById("settings-log") as HTMLSelectElement | null;
        if (logSel) {
            const logMap: Record<string, string> = {
                info: this.t("log_info"), warn: this.t("log_warn"), error: this.t("log_error"),
                debug: this.t("log_debug"), trace: this.t("log_trace")
            };
            for (const opt of Array.from(logSel.options)) {
                if (logMap[opt.value]) opt.textContent = logMap[opt.value];
            }
        }

        // Input placeholders
        const placeholders: [string, string][] = [
            ["extract-input",  "inputFile"],
            ["extract-output", "outputFolder"],
            ["pack-input",     "inputFolder"],
            ["pack-output",    "outputArchive"],
            ["extract-key",    "saltKey"],
            ["pack-key",       "saltKey"],
            ["list-input",     "inputFile"],
            ["differ-key",     "saltKey"],
            ["differ-old",     "inputFolder"],
            ["differ-new",     "inputFolder"],
            ["file-search-filter", "search"],
            ["terminal-input", "terminalPlaceholder"],
            ["differ-output",  "saveAsPath"],
        ];
        placeholders.forEach(([id, key]) => {
            const el = document.getElementById(id) as HTMLInputElement | null;
            if (el) el.placeholder = this.t(key);
        });

        // Preview pane initial text
        ["preview-visual", "preview-hex", "preview-details"].forEach(id => {
            const el = document.getElementById(id);
            if (el && !el.innerHTML.trim()) el.textContent = this.t("preview_select");
        });

        // Tabs + sidebar tooltips
        ["dashboard", "extract", "pack", "list", "differ", "jobs", "mods", "patcher", "features", "launcher", "settings"].forEach(tab => {
            const btn = document.querySelector(`.nav-item[data-tab="${tab}"]`) as HTMLElement;
            if (btn) {
                const label = this.t(`tab_${tab}`);
                const span = btn.querySelector('.nav-text');
                if (span) span.textContent = label;
                btn.dataset.tooltip = `tab_${tab}`;
            }
        });
    }

    private syncSettingsUI() {
        const ids = [
            { id: "theme", prop: "theme" },
            { id: "lang", prop: "locale" },
            { id: "log", prop: "log_level" }
        ];
        ids.forEach(item => {
            const el = document.getElementById(`settings-${item.id}`) as HTMLSelectElement;
            if (el) el.value = (this.config as any)[item.prop];
        });

        const rk = document.getElementById("settings-region-key") as HTMLInputElement;
        if (rk) rk.value = this.config.region_key || "";
        const ws = document.getElementById("settings-write-salt") as HTMLInputElement;
        if (ws) ws.value = this.config.write_salt || "";
        const pk = document.getElementById("pack-key") as HTMLInputElement;
        if (pk && !pk.value) pk.value = this.config.write_salt || "";
        const pv = document.getElementById("settings-pack-v1-version") as HTMLInputElement;
        if (pv) pv.value = String(this.config.pack_v1_version ?? 999);
        
        const toggles = [
            { id: "settings-assoc-it", prop: "associate_it" },
            { id: "settings-assoc-pack", prop: "associate_pack" },
            { id: "settings-assoc-it-full", prop: "associate_it_full" },
            { id: "settings-assoc-dds", prop: "associate_dds" },
            { id: "settings-assoc-pmg", prop: "associate_pmg" },
            { id: "settings-assoc-xmlcompiled", prop: "associate_xmlcompiled" },
            { id: "settings-auto-png", prop: "auto_convert_png" },
            { id: "settings-auto-dds", prop: "auto_convert_dds" },
            { id: "settings-fetch-remote-salts", prop: "fetch_remote_salts" },
            { id: "settings-app-update-check", prop: "app_update_check" },
            { id: "settings-app-auto-update", prop: "app_auto_update" },
            { id: "settings-mods-auto-update", prop: "mods_auto_update" },
            { id: "settings-launcher-auto-launch", prop: "launcher_auto_launch" },
            { id: "settings-launcher-auto-launch-all", prop: "launcher_auto_launch_all" },
            { id: "settings-launcher-minimize-on-launch", prop: "launcher_minimize_on_launch" },
            { id: "settings-auto-features", prop: "auto_convert_features" },
            { id: "settings-auto-pmg", prop: "auto_convert_pmg" },
            { id: "extract-auto-png", prop: "auto_convert_png" },
            { id: "pack-auto-dds", prop: "auto_convert_dds" },
            { id: "settings-startup-extract", prop: "startup_auto_extract" },
            { id: "settings-startup-switch", prop: "startup_auto_switch" },
            { id: "list-full-sequence", prop: "list_full_sequence" },
            { id: "extract-full-sequence", prop: "list_full_sequence" },
            { id: "settings-list-auto-expand", prop: "list_auto_expand" },
            { id: "audio-autoplay", prop: "audio_autoplay" },
            { id: "settings-audio-autoplay", prop: "audio_autoplay" },
            { id: "audio-loop", prop: "audio_loop" },
            { id: "settings-audio-loop", prop: "audio_loop" },
        ];

        toggles.forEach(t => {
            const el = document.getElementById(t.id) as HTMLInputElement;
            if (el) el.checked = (this.config as any)[t.prop];
        });
        document.getElementById("settings-launcher-auto-launch-all-wrap")?.classList.toggle("hidden", !this.config.launcher_auto_launch);

        const audioEl = document.getElementById("audio-elem") as HTMLAudioElement | null;
        if (audioEl) audioEl.loop = this.config.audio_loop ?? false;

        // Sync radio group for auto-select mode
        const mode = this.config.list_auto_select || "none";
        const radio = document.querySelector(`input[name="list-auto-select"][value="${mode}"]`) as HTMLInputElement;
        if (radio) radio.checked = true;

        // Sync sequence ignore list textarea
        const sil = document.getElementById("settings-sequence-ignore") as HTMLTextAreaElement;
        if (sil) sil.value = (this.config.sequence_ignore_list ?? []).join('\n');

        // Set tooltip on settings toggles from their label text
        const tooltipPairs: [string, string][] = [
            ["settings-startup-extract", "label_startup_extract"],
            ["settings-startup-switch",  "label_startup_switch"],
            ["settings-list-auto-expand","label_list_auto_expand"],
            ["settings-audio-autoplay",  "label_audio_autoplay"],
            ["settings-audio-loop",      "label_audio_loop"],
            ["settings-assoc-it",        "label_assoc_it"],
            ["settings-assoc-pack",      "label_assoc_pack"],
            ["settings-assoc-it-full",   "label_settings_assoc_it_full"],
            ["settings-auto-png",        "label_settings_auto_png"],
            ["settings-auto-dds",        "label_settings_auto_dds"],
            ["settings-auto-features",   "label_settings_auto_features"],
            ["settings-auto-pmg",        "label_settings_auto_pmg"],
            ["settings-lang",            "tooltip_lang"],
            ["settings-theme",           "tooltip_theme"],
            ["settings-log",             "tooltip_log_level"],
            ["btn_admin",                "tooltip_admin"],
            ["btn_wipe",                 "tooltip_wipe"],
            ["btn_open_config_dir",      "tooltip_open_config_dir"],
            ["btn_reset_config",         "tooltip_reset_config"],
            ["btn_wipe_assoc",           "tooltip_wipe_assoc"],
            ["btn-open-mods-dir",        "tooltip_open_mods_dir"],
            ["btn-apply-mods-game",      "tooltip_mods_apply_game"],
            ["btn-new-mod-template",     "tooltip_new_mod_template"],
        ];
        tooltipPairs.forEach(([id, key]) => {
            const el = document.getElementById(id);
            if (el) {
                el.dataset.tooltip = key;
                // Also set on parent label.switch so the visible slider gets the tooltip
                if (el instanceof HTMLInputElement && el.type === "checkbox" && el.parentElement?.classList.contains("switch")) {
                    el.parentElement.dataset.tooltip = key;
                }
            }
        });

        // Set tooltips on .sys-stat spans — use the ID as the key so the resolver
        // translates dynamically at display time (survives locale changes without re-calling this)
        // One tooltip per row, on the row, its label and its switch. The key is the
        // row's or switch's own, else tooltip_<name> for a label_<name> label, else
        // the label text. A button in the row keeps its own tooltip.
        const isKey = (k: string | undefined) => !!k && this.t(k) !== k;
        document.querySelectorAll<HTMLElement>(".sys-stat").forEach(row => {
            const span = row.querySelector<HTMLElement>(":scope > span");
            const sw = row.querySelector<HTMLElement>("label.switch");
            const box = sw?.querySelector<HTMLElement>("input");
            const labelKey = [span?.dataset.i18n, span?.id].find(isKey) ?? "";
            const named = labelKey.startsWith("label_") ? "tooltip_" + labelKey.slice(6) : "";
            const key = row.dataset.tooltip || sw?.dataset.tooltip || box?.dataset.tooltip
                || (isKey(named) ? named : labelKey);
            if (!key) return;
            for (const el of [row, span, sw, box]) if (el) el.dataset.tooltip = key;
        });
        // A form field's label shows the field's tooltip, and the other way round.
        document.querySelectorAll<HTMLElement>("#settings label + input, #settings label + select, #settings label + textarea").forEach(field => {
            const label = field.previousElementSibling as HTMLElement;
            const key = label.dataset.tooltip || field.dataset.tooltip;
            if (key) { label.dataset.tooltip = key; field.dataset.tooltip = key; }
        });

        // Set tooltips on radio labels
        document.querySelectorAll<HTMLElement>("#list-auto-select-group label.radio-label").forEach(label => {
            const span = label.querySelector<HTMLElement>("span[id]");
            if (span?.id) label.dataset.tooltip = span.id;
        });

        this.syncCustomizerUI();
    }

    private applyTheme() {
        const cls = `theme-${this.config.theme}`;
        document.documentElement.className = cls;
        document.body.className = cls;
        this.applyThemeOverrides();
        // index.html paints this background before app.ts loads on the next start.
        const bg = this.themeBackground();
        document.documentElement.style.background = bg;
        try {
            localStorage.setItem("mabi_theme", this.config.theme);
            localStorage.setItem("mabi_theme_bg", bg);
        } catch { /* no storage: the next start paints the default first */ }
        this.syncCustomizerUI();
    }

    /** The theme's page color (--bg-deep, overrides included) as #rrggbb. */
    private themeBackground(): string {
        const v = getComputedStyle(document.body).getPropertyValue("--bg-deep").trim();
        return /^#[0-9a-f]{6}$/i.test(v) ? v : "#0a111a";
    }

    private applyThemeOverrides() {
        const o = this.config.theme_overrides ?? {};
        // The theme class (.theme-*) is on BOTH <html> and <body> and redefines every
        // color var. A var set only inline on <html> is therefore shadowed by <body>'s
        // class rule and never reaches the UI, so the overrides go inline on both.
        const targets = [document.documentElement.style, document.body.style];
        const managed = ['--bg-deep', '--bg-sidebar', '--bg-input', '--bg-terminal', '--bg-surface',
            '--accent-cyan', '--accent-blue', '--accent-neon', '--text-primary', '--text-muted',
            '--border-glass', '--grad-body', '--ui-font', '--text-input', '--text-muted-input',
            '--text-sidebar', '--text-muted-sidebar'];
        // Clear first so the theme's own values can be read as defaults below.
        for (const s of targets) for (const p of managed) s.removeProperty(p);

        const vars: Record<string, string> = {};
        const put = (v: string | undefined, prop: string) => { if (v) vars[prop] = v; };
        put(o.bg_deep, '--bg-deep');
        put(o.bg_deep, '--grad-body'); // light themes paint body with a gradient instead of --bg-deep
        put(o.bg_sidebar, '--bg-sidebar');
        put(o.bg_input, '--bg-input');
        put(o.bg_deep ?? o.bg_surface_color, '--bg-terminal');
        put(o.accent_cyan, '--accent-cyan');
        put(o.accent_blue, '--accent-blue');
        put(o.accent_cyan, '--accent-neon');
        put(o.text_primary, '--text-primary');
        put(o.text_muted, '--text-muted');
        put(o.font_family, '--ui-font');

        const rgba = (color: string, alpha: number) => {
            const hex = this.cssColorToHex(color);
            const r = parseInt(hex.slice(1,3), 16);
            const g = parseInt(hex.slice(3,5), 16);
            const b = parseInt(hex.slice(5,7), 16);
            return `rgba(${r},${g},${b},${alpha.toFixed(2)})`;
        };
        if (o.bg_surface_color !== undefined || o.surface_opacity !== undefined) {
            const themeSurface = this.getCssVar('--bg-surface');
            const base = o.bg_surface_color ?? themeSurface;
            const pct = o.surface_opacity ?? this.rgbaOpacity(themeSurface);
            vars['--bg-surface'] = rgba(base, pct / 100);
        }
        if (o.border_color !== undefined || o.border_opacity !== undefined) {
            const themeBorder = this.getCssVar('--border-glass');
            const base = o.border_color ?? themeBorder;
            const pct = o.border_opacity ?? this.rgbaOpacity(themeBorder);
            vars['--border-glass'] = rgba(base, pct / 100);
        }

        // Overrides can pair a background with text of nearly the same color (for
        // example #282928 text on #960032). Text below WCAG contrast 4.5 (body) or
        // 3.0 (muted labels) against either background switches to white or near-black.
        const lum = (c: string) => {
            const hex = this.cssColorToHex(c);
            const ch = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
                .map(v => v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4));
            return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
        };
        const contrast = (a: string, b: string) => {
            const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
            return (hi + 0.05) / (lo + 0.05);
        };
        // Text below WCAG contrast 4.5 (body) or 3.0 (muted labels) against its
        // background switches to white or near-black. The page (--bg-deep), the
        // sidebar (--bg-sidebar) and inputs/lists (--bg-input) can differ, so each
        // gets its own text pair; CSS points the sidebar and inputs at theirs.
        const readable = (prop: string, from: string, bgProp: string, min: number, light: string, dark: string) => {
            const bg = vars[bgProp] ?? this.getCssVar(bgProp);
            const color = vars[from] ?? this.getCssVar(from);
            if (!bg || !color || contrast(color, bg) >= min) return;
            vars[prop] = contrast(light, bg) >= contrast(dark, bg) ? light : dark;
        };
        // Page text first: the sidebar and input pairs start from its result.
        readable('--text-primary', '--text-primary', '--bg-deep', 4.5, '#ffffff', '#111111');
        readable('--text-muted', '--text-muted', '--bg-deep', 3.0, '#e8e8e8', '#333333');
        readable('--text-sidebar', '--text-primary', '--bg-sidebar', 4.5, '#ffffff', '#111111');
        readable('--text-muted-sidebar', '--text-muted', '--bg-sidebar', 3.0, '#e8e8e8', '#444444');
        readable('--text-input', '--text-primary', '--bg-input', 4.5, '#ffffff', '#111111');
        readable('--text-muted-input', '--text-muted', '--bg-input', 3.0, '#e8e8e8', '#444444');

        for (const s of targets) for (const [p, v] of Object.entries(vars)) s.setProperty(p, v);

        const s = document.documentElement.style;
        if (o.font_size) s.fontSize = `${o.font_size}px`;
        else s.fontSize = '';
        this.pushBrowserTheme();
    }

    /** Send the current theme colors to the Browser tab, which maps them onto the
     *  website's CSS variables (site.rs). Runs after every theme or customizer change. */
    private pushBrowserTheme() {
        if (!isTauri()) return;
        const css = getComputedStyle(document.body);
        const v = (n: string) => css.getPropertyValue(n).trim();
        const bg = v('--bg-deep') || '#16171d';
        const accent = v('--accent-cyan') || '#38bdf8';
        const hex = this.cssColorToHex(bg);
        const [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16));
        const alpha = (c: string, a: number) => {
            const h = this.cssColorToHex(c);
            return `rgba(${parseInt(h.slice(1, 3), 16)},${parseInt(h.slice(3, 5), 16)},${parseInt(h.slice(5, 7), 16)},${a})`;
        };
        const theme = {
            bg, surface: v('--bg-surface'), input: v('--bg-input'),
            text: v('--text-primary'), muted: v('--text-muted'), border: v('--border-glass'),
            accent, accentBg: alpha(accent, 0.15), accentBorder: alpha(accent, 0.5),
            font: v('--ui-font'),
            dark: (0.299 * r + 0.587 * g + 0.114 * b) < 140,
        };
        invoke("browser_set_theme", { theme }).catch(() => { /* Browser tab not supported here */ });
    }

    private getCssVar(name: string): string {
        return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    }

    private cssColorToHex(cssVal: string): string {
        const v = cssVal.trim();
        if (v.startsWith('#')) return v.length === 4
            ? '#' + v[1]+v[1]+v[2]+v[2]+v[3]+v[3]
            : v.slice(0,7);
        const m = v.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
        if (m) return '#' + [m[1],m[2],m[3]].map(n => parseInt(n).toString(16).padStart(2,'0')).join('');
        return '#000000';
    }

    private rgbaOpacity(cssVal: string): number {
        const m = cssVal.trim().match(/rgba\([^,]+,[^,]+,[^,]+,\s*([\d.]+)/);
        return m ? Math.round(parseFloat(m[1]) * 100) : 100;
    }

    private syncCustomizerUI() {
        const o = this.config.theme_overrides ?? {};
        const get = (prop: string) => this.cssColorToHex(this.getCssVar(prop));

        const setColor = (id: string, val: string | undefined, fallbackProp: string) => {
            const el = document.getElementById(id) as HTMLInputElement | null;
            if (el) el.value = val ?? get(fallbackProp);
        };
        setColor('tc-bg-deep',       o.bg_deep,          '--bg-deep');
        setColor('tc-bg-sidebar',    o.bg_sidebar,       '--bg-sidebar');
        setColor('tc-bg-input',      o.bg_input,         '--bg-input');
        setColor('tc-bg-surface',    o.bg_surface_color, '--bg-surface');
        setColor('tc-border-color',  o.border_color,     '--border-glass');
        setColor('tc-accent-cyan',   o.accent_cyan,      '--accent-cyan');
        setColor('tc-accent-blue',   o.accent_blue,      '--accent-blue');
        setColor('tc-text-primary',  o.text_primary,     '--text-primary');
        setColor('tc-text-muted',    o.text_muted,       '--text-muted');

        const surf = o.surface_opacity ?? this.rgbaOpacity(this.getCssVar('--bg-surface'));
        const bord = o.border_opacity  ?? this.rgbaOpacity(this.getCssVar('--border-glass'));
        const fsize = o.font_size ?? 14;

        const setSlider = (id: string, valId: string, v: number, suffix: string) => {
            const el = document.getElementById(id) as HTMLInputElement | null;
            const lbl = document.getElementById(valId);
            if (el) el.value = String(v);
            if (lbl) lbl.textContent = v + suffix;
        };
        setSlider('tc-surface-opacity', 'tc-surface-opacity-val', surf, '%');
        setSlider('tc-border-opacity',  'tc-border-opacity-val',  bord, '%');
        setSlider('tc-font-size',        'tc-font-size-val',      fsize, 'px');

        const ff = document.getElementById('tc-font-family') as HTMLSelectElement | null;
        if (ff) ff.value = o.font_family ?? '';

        // Populate saved themes dropdown
        const sel = document.getElementById('custom-theme-select') as HTMLSelectElement | null;
        if (sel) {
            sel.innerHTML = '';
            const none = document.createElement('option');
            none.value = '';
            none.dataset.i18n = 'theme_saved_themes';
            none.textContent = this.t('theme_saved_themes');
            sel.appendChild(none);
            for (const name of Object.keys(this.config.custom_themes ?? {})) {
                const opt = document.createElement('option');
                opt.value = name;
                opt.textContent = name;
                sel.appendChild(opt);
            }
        }
    }

    private setupThemeCustomizer() {
        const update = (key: keyof ThemeOverrides, value: any) => {
            if (!this.config.theme_overrides || typeof this.config.theme_overrides !== 'object') this.config.theme_overrides = {};
            (this.config.theme_overrides as any)[key] = value;
            this.applyThemeOverrides();
            this.saveConfig();
        };

        const bindColor = (id: string, key: keyof ThemeOverrides) => {
            // 'input' fires live while dragging in the picker; some WebView color
            // dialogs only fire 'change' when they close, so listen to both.
            const el = document.getElementById(id);
            const onPick = (e: Event) => update(key, (e.target as HTMLInputElement).value);
            el?.addEventListener('input', onPick);
            el?.addEventListener('change', onPick);
        };
        const bindSlider = (id: string, valId: string, key: keyof ThemeOverrides, suffix: string) => {
            document.getElementById(id)?.addEventListener('input', (e) => {
                const v = parseInt((e.target as HTMLInputElement).value);
                const lbl = document.getElementById(valId);
                if (lbl) lbl.textContent = v + suffix;
                update(key, v);
            });
        };

        bindColor('tc-bg-deep',      'bg_deep');
        bindColor('tc-bg-sidebar',   'bg_sidebar');
        bindColor('tc-bg-input',     'bg_input');
        bindColor('tc-bg-surface',   'bg_surface_color');
        bindColor('tc-border-color', 'border_color');
        bindColor('tc-accent-cyan',  'accent_cyan');
        bindColor('tc-accent-blue',  'accent_blue');
        bindColor('tc-text-primary', 'text_primary');
        bindColor('tc-text-muted',   'text_muted');

        bindSlider('tc-surface-opacity', 'tc-surface-opacity-val', 'surface_opacity', '%');
        bindSlider('tc-border-opacity',  'tc-border-opacity-val',  'border_opacity',  '%');
        bindSlider('tc-font-size',       'tc-font-size-val',       'font_size',       'px');

        document.getElementById('tc-font-family')?.addEventListener('change', (e) => {
            update('font_family', (e.target as HTMLSelectElement).value || undefined);
        });

        document.getElementById('btn-theme-reset')?.addEventListener('click', () => {
            this.config.theme_overrides = {};
            this.applyTheme();
            this.syncCustomizerUI();
            this.saveConfig();
        });

        document.getElementById('btn-theme-save')?.addEventListener('click', () => {
            const nameEl = document.getElementById('custom-theme-name') as HTMLInputElement | null;
            const name = nameEl?.value.trim();
            if (!name) { alert(this.t("theme_name_required")); return; }
            if (!this.config.custom_themes) this.config.custom_themes = {};
            this.config.custom_themes[name] = { ...this.config.theme_overrides };
            this.saveConfig();
            this.syncCustomizerUI();
            // Select the newly saved theme in the dropdown and show feedback
            const sel = document.getElementById('custom-theme-select') as HTMLSelectElement | null;
            if (sel) sel.value = name;
            if (nameEl) {
                nameEl.value = '';
                nameEl.placeholder = this.t("theme_saved_as", [name]);
                setTimeout(() => { nameEl.placeholder = this.t("theme_name_placeholder"); }, 2000);
            }
        });

        document.getElementById('btn-theme-load')?.addEventListener('click', () => {
            const sel = document.getElementById('custom-theme-select') as HTMLSelectElement | null;
            const name = sel?.value;
            if (!name || !this.config.custom_themes?.[name]) return;
            this.config.theme_overrides = { ...this.config.custom_themes[name] };
            this.applyThemeOverrides();
            this.syncCustomizerUI();
            this.saveConfig();
        });

        document.getElementById('btn-theme-delete')?.addEventListener('click', () => {
            const sel = document.getElementById('custom-theme-select') as HTMLSelectElement | null;
            const name = sel?.value;
            if (!name || !this.config.custom_themes?.[name]) return;
            if (!confirm(this.t("confirm_delete_theme", [name]))) return;
            delete this.config.custom_themes[name];
            this.saveConfig();
            this.syncCustomizerUI();
        });
    }

    private setGauge(arcId: string, pct: number) {
        const arc = document.getElementById(arcId) as SVGPathElement | null;
        if (!arc) return;
        // Half-circle arc from (10,65) to (110,65) via top — circumference ≈ 157px
        const CIRC = 157;
        const fill = Math.max(0, Math.min(1, pct / 100)) * CIRC;
        arc.setAttribute("stroke-dasharray", `${fill.toFixed(1)} ${CIRC}`);
        // Color shift: green → yellow → red
        const hue = Math.round(120 - pct * 1.2);
        arc.style.stroke = `hsl(${hue},80%,55%)`;
    }

    /** Compares the installed game with the patch server and shows the result on the
     *  Patcher tab. Returns whether files need an update, or null when the check failed. */
    private async checkGameUpdate(gamePath: string): Promise<boolean | null> {
        // The Patcher tab and Settings > Launcher > Game Update Check show the same result.
        const setText = (msg: string, ok?: boolean) => {
            const statusEl = document.getElementById("patcher-status");
            if (statusEl) {
                statusEl.textContent = msg;
                statusEl.style.color = ok === false ? "var(--accent-neon)" : ok === true ? "var(--accent-cyan)" : "var(--text-muted)";
            }
            const settingsEl = document.getElementById("launcher-update-status");
            if (settingsEl) {
                settingsEl.textContent = msg;
                settingsEl.className = "launcher-update-status" + (ok === false ? " error" : ok === true ? " up-to-date" : "");
                settingsEl.classList.remove("hidden");
            }
        };
        const report = (msg: string, ok: boolean | undefined, level: "info" | "warn" = "info") => {
            setText(msg, ok);
            this.log(`${this.t("log_tag_patcher")} ${msg}`, level);
        };
        setText(this.t("patcher_checking"));
        this.log(this.t("log_patcher_checking_updates"));
        try {
            const res = await invoke("check_patch_version", { gamePath, session: this.launcherSession }) as any;
            this.keepRefreshedSession(res.session);
            const local = String(res.local_version ?? "?");
            const localEl = document.getElementById("patcher-version-local");
            const remoteEl = document.getElementById("patcher-version-remote");
            if (localEl) localEl.textContent = String(res.local_version ?? "—");
            if (remoteEl) remoteEl.textContent = String(res.remote_version ?? "—");
            if (res.relogin_required) {
                report(this.t("patcher_remote_expired", [local]), false, "warn");
                await this.promptRelogin();
                return null;
            }
            if (!res.remote_hash) {
                // Nexon's current manifest could not be read: say why.
                const msg = !this.launcherSession
                    ? this.t("patcher_remote_need_login", [local])
                    : this.t("patcher_remote_unreachable", [local, this.cleanErr(res.error ?? "")]);
                report(msg, false, "warn");
                return null;
            }
            if (res.needs_update) {
                report(res.remote_version != null
                    ? this.t("log_patcher_update_available", [local, String(res.remote_version)])
                    : this.t("patcher_update_version_unknown", [local]), false);
            } else {
                report(res.local_version != null
                    ? this.t("log_patcher_up_to_date", [local])
                    : this.t("patcher_up_to_date_version_unknown"), true);
            }
            return !!res.needs_update;
        } catch(e) {
            if (this.isReloginError(e)) {
                report(this.t("patcher_remote_expired", ["?"]), false, "warn");
                await this.promptRelogin();
                return null;
            }
            report(this.t("patcher_check_failed", [this.cleanErr(e)]), false, "warn");
            return null;
        }
    }

    /** Startup game check. Auto-update checks first and patches only when the
     *  server has newer files; check-only logs the result. Returns false when the
     *  game files are known to be out of date afterwards. */
    private async startupGameUpdate(): Promise<boolean> {
        const gp = this.config.patcher_game_path;
        if (!gp) return true;
        const auto = this.config.patcher_auto_update;
        if (!auto && !this.config.patcher_check_on_start) return true;
        // check_patch_version and patching both use the profile's session.
        await this.profilesReady;
        const needsUpdate = await this.checkGameUpdate(gp);
        if (!auto) return needsUpdate !== true;
        if (needsUpdate === false) {
            this.log(this.t("log_patcher_autoupdate_skip"), "info");
            return true;
        }
        this.log(this.t("log_patcher_autoupdate"), "info");
        return this.runPatcher(gp, false);
    }

    private setupPatcherTab() {
        const gamePathEl = () => document.getElementById("patcher-game-path") as HTMLInputElement | null;
        const getGamePath = () => gamePathEl()?.value?.trim() ?? "";
        const statusEl = document.getElementById("patcher-status");
        const setText = (msg: string, ok?: boolean) => {
            if (!statusEl) return;
            statusEl.textContent = msg;
            statusEl.style.color = ok === false ? "var(--accent-neon)" : ok === true ? "var(--accent-cyan)" : "var(--text-muted)";
        };

        // Restore saved game path
        if (this.config.patcher_game_path) {
            const el = gamePathEl();
            if (el) el.value = this.config.patcher_game_path;
        }

        // Custom patch server toggle (in Launcher settings)
        const hyddwnChk = document.getElementById("patcher-hyddwn-enable") as HTMLInputElement | null;
        const hyddwnUrlRow = document.getElementById("patcher-hyddwn-url-row");
        const updateHyddwnRow = () => {
            if (hyddwnUrlRow) hyddwnUrlRow.style.display = this.config.patcher_hyddwn_enabled ? "" : "none";
        };
        if (hyddwnChk) hyddwnChk.checked = this.config.patcher_hyddwn_enabled;
        updateHyddwnRow();
        hyddwnChk?.addEventListener("change", () => {
            this.config.patcher_hyddwn_enabled = hyddwnChk.checked;
            updateHyddwnRow();
            this.saveConfig();
        });

        // Folder browse (directory picker)
        document.getElementById("btn-patcher-browse")?.addEventListener("click", async () => {
            const chosen = await open({ directory: true, title: this.t("dlg_select_mabi_folder") });
            if (!chosen) return;
            const p = typeof chosen === "string" ? chosen : (chosen as any).path ?? chosen[0];
            const el = gamePathEl();
            if (el) el.value = p;
            this.config.patcher_game_path = p;
            this.saveConfig();
        });
        gamePathEl()?.addEventListener("blur", () => {
            this.config.patcher_game_path = getGamePath();
            this.saveConfig();
        });

        // Check for updates
        document.getElementById("btn-patcher-check")?.addEventListener("click", () => {
            const gp = getGamePath();
            if (!gp) { setText(this.t("patcher_set_path_first"), false); return; }
            this.checkGameUpdate(gp);
        });

        // Patch / Repair buttons
        document.getElementById("btn-patcher-patch")?.addEventListener("click", async () => {
            const gp = getGamePath();
            if (!gp) { setText(this.t("patcher_set_path_first"), false); return; }
            await this.runPatcher(gp, false);
        });
        document.getElementById("btn-patcher-repair")?.addEventListener("click", async () => {
            const gp = getGamePath();
            if (!gp) { setText(this.t("patcher_set_path_first"), false); return; }
            // Repair = SHA1-check every file and re-download only bad ones.
            await this.runPatcher(gp, false, true);
        });

        // Verify button
        document.getElementById("btn-patcher-verify")?.addEventListener("click", async () => {
            const gp = getGamePath();
            if (!gp) { setText(this.t("patcher_set_path_first"), false); return; }
            setText(this.t("patcher_verifying"));
            this.log(this.t("log_patcher_verifying", [gp]));
            try {
                const res = await invoke("verify_game_files", { gamePath: gp }) as any;
                if (res.error && !res.version) { setText(this.t("msg_error_fmt", [String(res.error)]), false); this.log(this.t("msg_error_fmt", [String(res.error)])); return; }
                const managed = res.managed_version ?? res.version ?? 0;
                const local = res.local_version ?? res.version ?? 0;
                const bt = res.buildtime ? new Date(res.buildtime * 1000).toLocaleDateString() : "";
                const verLabel = (managed !== local) ? this.t("patcher_ver_local", [String(managed), String(local)]) : `v${managed}`;
                const header = verLabel + (bt ? ` (${bt})` : "") + " — " + this.t("patcher_verify_summary", [String(res.files_ok ?? 0), String(res.files_missing ?? 0), String(res.files_mismatched ?? 0)]);
                if (res.ok) {
                    setText(header, true);
                    this.log(this.t("log_patcher_verify_ok", [header]));
                    const localEl = document.getElementById("patcher-version-local");
                    if (localEl && local) localEl.textContent = String(local);
                } else {
                    const missStr = (res.missing ?? []).slice(0, 5).join(", ");
                    const mismStr = (res.mismatched ?? []).slice(0, 3).map((m: any) => m.path ?? m).join(", ");
                    setText(header, false);
                    this.log(this.t("log_patcher_verify_issues", [header]));
                    if (missStr) this.log(this.t("log_patcher_missing", [missStr]));
                    if (mismStr) this.log(this.t("log_patcher_wrong", [mismStr]));
                }
            } catch(e) {
                setText(this.t("msg_error_fmt", [String(e)]), false);
                this.log(this.t("log_patcher_verify_error", [String(e)]));
            }
        });

        // Stop button
        document.getElementById("btn-patcher-stop")?.addEventListener("click", () => {
            this.log(this.t("log_patcher_stop_requested"));
            invoke(this.scanRunning ? "patch_scan_cancel" : "patch_cancel").catch(() => {});
        });

        // Pause / Resume button (shown next to Stop while patching)
        document.getElementById("btn-patcher-pause")?.addEventListener("click", async () => {
            const pause = !this.patchPaused;
            try {
                await invoke(pause ? "patch_pause" : "patch_resume");
                this.setPatchPaused(pause);
                this.log(this.t(pause ? "log_patcher_paused" : "log_patcher_resumed"));
            } catch (e) {
                this.log(this.t("msg_error_fmt", [String(e)]), "error");
            }
        });

        // Choose which files to update
        document.getElementById("btn-patcher-scan")?.addEventListener("click", () => {
            const gp = getGamePath();
            if (!gp) { setText(this.t("patcher_set_path_first"), false); return; }
            this.scanPatchFiles(gp);
        });
        document.getElementById("btn-scan-select-all")?.addEventListener("click", () => this.setScanSelection(true));
        document.getElementById("btn-scan-select-none")?.addEventListener("click", () => this.setScanSelection(false));
        document.getElementById("btn-scan-close")?.addEventListener("click", () => {
            document.getElementById("patcher-scan-panel")?.classList.add("hidden");
        });
        document.getElementById("btn-scan-patch-selected")?.addEventListener("click", async () => {
            const gp = getGamePath();
            if (!gp) { setText(this.t("patcher_set_path_first"), false); return; }
            const only = Array.from(document.querySelectorAll<HTMLInputElement>("#patcher-scan-list input[type=checkbox]:checked"))
                .map(cb => cb.dataset.path || "").filter(Boolean);
            if (only.length === 0) { setText(this.t("patcher_nothing_selected"), false); return; }
            document.getElementById("patcher-scan-panel")?.classList.add("hidden");
            await this.runPatcher(gp, false, false, only);
        });

        // Check all installs (Patcher tab)
        document.getElementById("btn-patcher-installs")?.addEventListener("click", () => this.checkAllInstalls("patcher-installs-panel"));

        // Settings > Patcher subtab wiring (elements live in stab-patcher but found by ID)
        const autoUpdateChk = document.getElementById("patcher-auto-update") as HTMLInputElement | null;
        const checkOnStartChk = document.getElementById("patcher-check-on-start") as HTMLInputElement | null;
        const focusWhilePatchingChk = document.getElementById("patcher-focus-while-patching") as HTMLInputElement | null;
        const focusOnStartChk = document.getElementById("patcher-focus-on-start") as HTMLInputElement | null;
        const runElevatedChk = document.getElementById("patcher-run-elevated") as HTMLInputElement | null;
        const maxWorkersEl = document.getElementById("patcher-max-workers") as HTMLInputElement | null;
        const hyddwnUrlEl = document.getElementById("patcher-hyddwn-url") as HTMLInputElement | null;
        const launchNexonEl = document.getElementById("launch-use-nexon-launcher") as HTMLInputElement | null;
        const showLoggedInEl = document.getElementById("launcher-show-time-logged-in") as HTMLInputElement | null;
        const sessionFallbackEl = document.getElementById("launcher-session-fallback") as HTMLInputElement | null;
        const launchCmdEl = document.getElementById("launch-cmd-override") as HTMLTextAreaElement | null;
        const prePatchEl = document.getElementById("pre-patch-cmd") as HTMLTextAreaElement | null;
        const postPatchEl = document.getElementById("post-patch-cmd") as HTMLTextAreaElement | null;
        const preLaunchEl = document.getElementById("pre-launch-cmd") as HTMLTextAreaElement | null;
        const postLaunchEl = document.getElementById("post-launch-cmd") as HTMLTextAreaElement | null;
        const ignoreListEl = document.getElementById("patcher-ignore-list") as HTMLTextAreaElement | null;
        const productIdEl = document.getElementById("settings-product-id") as HTMLInputElement | null;

        if (autoUpdateChk) autoUpdateChk.checked = this.config.patcher_auto_update;
        if (checkOnStartChk) checkOnStartChk.checked = this.config.patcher_check_on_start ?? true;
        if (focusWhilePatchingChk) focusWhilePatchingChk.checked = this.config.patcher_focus_while_patching ?? true;
        if (focusOnStartChk) focusOnStartChk.checked = this.config.patcher_focus_on_start;
        if (runElevatedChk) runElevatedChk.checked = this.config.patcher_run_elevated ?? false;
        if (maxWorkersEl) maxWorkersEl.value = String(this.config.patcher_max_workers ?? 10);
        if (hyddwnUrlEl && this.config.patcher_hyddwn_url) hyddwnUrlEl.value = this.config.patcher_hyddwn_url;
        if (launchNexonEl) launchNexonEl.checked = this.config.launch_use_nexon_launcher ?? false;
        if (showLoggedInEl) showLoggedInEl.checked = this.config.launcher_show_time_logged_in ?? true;
        if (sessionFallbackEl) sessionFallbackEl.checked = this.config.launcher_session_fallback ?? false;
        if (launchCmdEl) launchCmdEl.value = this.config.launch_cmd_override ?? "";
        if (productIdEl) productIdEl.value = String(this.config.product_id || 10200);
        // Hooks + ignore list come from the config shared with the CLI/REST API.
        this.loadSharedConfig().then(() => {
            const h = this.sharedConfig.hooks;
            if (prePatchEl) prePatchEl.value = h.before_patch ?? "";
            if (postPatchEl) postPatchEl.value = h.after_patch ?? "";
            if (preLaunchEl) preLaunchEl.value = h.before_launch ?? "";
            if (postLaunchEl) postLaunchEl.value = h.after_launch ?? "";
            if (ignoreListEl) ignoreListEl.value = this.sharedConfig.ignore.join("\n");
            this.revalidateAllHooks();
        });

        autoUpdateChk?.addEventListener("change", () => { this.config.patcher_auto_update = autoUpdateChk.checked; this.saveConfig(); });
        checkOnStartChk?.addEventListener("change", () => { this.config.patcher_check_on_start = checkOnStartChk.checked; this.saveConfig(); });
        focusWhilePatchingChk?.addEventListener("change", () => { this.config.patcher_focus_while_patching = focusWhilePatchingChk.checked; this.saveConfig(); });
        focusOnStartChk?.addEventListener("change", () => { this.config.patcher_focus_on_start = focusOnStartChk.checked; this.saveConfig(); });
        runElevatedChk?.addEventListener("change", () => { this.config.patcher_run_elevated = runElevatedChk.checked; this.saveConfig(); });
        maxWorkersEl?.addEventListener("change", () => {
            const v = parseInt(maxWorkersEl.value, 10);
            this.config.patcher_max_workers = isNaN(v) ? 10 : Math.min(32, Math.max(1, v));
            maxWorkersEl.value = String(this.config.patcher_max_workers);
            this.saveConfig();
        });
        hyddwnUrlEl?.addEventListener("blur", () => {
            this.config.patcher_hyddwn_url = hyddwnUrlEl.value.trim() || "http://127.0.0.1:11000";
            this.saveConfig();
        });
        launchNexonEl?.addEventListener("change", () => { this.config.launch_use_nexon_launcher = launchNexonEl.checked; this.saveConfig(); });
        showLoggedInEl?.addEventListener("change", () => {
            this.config.launcher_show_time_logged_in = showLoggedInEl.checked;
            this.saveConfig();
            this.refreshProfileLabels();
        });
        sessionFallbackEl?.addEventListener("change", () => { this.config.launcher_session_fallback = sessionFallbackEl.checked; this.saveConfig(); });
        launchCmdEl?.addEventListener("blur", () => { this.config.launch_cmd_override = launchCmdEl.value.trim(); this.saveConfig(); });
        prePatchEl?.addEventListener("blur", () => { this.sharedConfig.hooks.before_patch = prePatchEl.value.trim(); this.saveSharedConfig(); });
        postPatchEl?.addEventListener("blur", () => { this.sharedConfig.hooks.after_patch = postPatchEl.value.trim(); this.saveSharedConfig(); });
        preLaunchEl?.addEventListener("blur", () => { this.sharedConfig.hooks.before_launch = preLaunchEl.value.trim(); this.saveSharedConfig(); });
        postLaunchEl?.addEventListener("blur", () => { this.sharedConfig.hooks.after_launch = postLaunchEl.value.trim(); this.saveSharedConfig(); });
        // Hook validation: green when the command resolves, orange when it will not run.
        this.setupHookValidation(prePatchEl, "hook-status-pre-patch");
        this.setupHookValidation(postPatchEl, "hook-status-post-patch");
        this.setupHookValidation(preLaunchEl, "hook-status-pre-launch");
        this.setupHookValidation(postLaunchEl, "hook-status-post-launch");
        ignoreListEl?.addEventListener("blur", () => {
            this.sharedConfig.ignore = ignoreListEl.value.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
            this.saveSharedConfig();
        });
        productIdEl?.addEventListener("change", () => {
            const v = parseInt(productIdEl.value, 10);
            this.config.product_id = isNaN(v) || v <= 0 ? 10200 : v;
            productIdEl.value = String(this.config.product_id);
            this.saveConfig();
            this.refreshNews();
        });

        // Patcher settings: version refresh + force re-download + clear cache
        document.getElementById("btn-patcher-settings-check")?.addEventListener("click", async () => {
            const gp = this.config.patcher_game_path;
            if (!gp) return;
            try {
                const res = await invoke("check_patch_version", { gamePath: gp, session: this.launcherSession }) as any;
                this.keepRefreshedSession(res.session);
                const el = document.getElementById("patcher-settings-version");
                if (el) el.textContent = `v${res.local_version ?? "?"}`;
                if (res.relogin_required) await this.promptRelogin();
            } catch {}
        });
        document.getElementById("btn-patcher-force-repair")?.addEventListener("click", async () => {
            const gp = this.config.patcher_game_path;
            if (!gp) return;
            document.querySelector('.nav-item[data-tab="patcher"]')?.dispatchEvent(new Event('click'));
            await this.runPatcher(gp, true);
        });
        document.getElementById("btn-patcher-clear-cache")?.addEventListener("click", async () => {
            const gp = this.config.patcher_game_path;
            if (!gp) return;
            const el = document.getElementById("patcher-settings-version");
            try {
                const res = await invoke("clear_patch_cache", { gamePath: gp }) as any;
                if (el) el.textContent = res.deleted ? this.t("patcher_cache_cleared") : this.t("patcher_no_cache");
            } catch(e) {
                if (el) el.textContent = this.t("msg_error_fmt", [String(e)]);
            }
        });

        // Progress event listeners
        import("./platform/event").then(({ listen }) => {
            // Global progress bar
            listen("patch-progress", (event: any) => {
                const e = event.payload as {
                    phase: string; current_file: string;
                    parts_done: number; parts_total: number;
                    files_done: number; files_total: number;
                    pct: number; speed_bps?: number; error?: string;
                };
                const wrap = document.getElementById("patcher-progress-wrap");
                const bar = document.getElementById("patcher-progress-bar");
                const detail = document.getElementById("patcher-progress-detail");
                const speedEl = document.getElementById("patcher-speed");
                const pipeBar = document.getElementById("dash-pipe-extract");
                const pipeLabel = document.getElementById("dash-pipe-label");
                const pipeCard = document.getElementById("dash-pipe-card");
                const stopBtn = document.getElementById("btn-patcher-stop");
                const pct = Math.round(e.pct);
                if (e.phase === "done" || e.phase === "error") {
                    if (wrap) wrap.style.display = "none";
                    if (pipeCard) pipeCard.style.display = "none";
                    if (pipeBar) pipeBar.style.width = "0%";
                    if (pipeLabel) pipeLabel.textContent = this.t("dash_pipe_idle");
                    if (stopBtn) stopBtn.style.display = "none";
                    this.setPatchPaused(false, true);
                    this.updateProgress(0, "");
                    if (e.error) this.log(this.t("msg_error_fmt", [this.cleanErr(e.error)]));
                    // Clear all worker bars on completion
                    const barsEl = document.getElementById("patcher-bars");
                    if (barsEl) barsEl.innerHTML = "";
                    this.workerBars.clear();
                } else {
                    if (pipeCard) pipeCard.style.display = "";
                    if (wrap) wrap.style.display = "block";
                    if (bar) bar.style.width = pct + "%";
                    if (stopBtn) stopBtn.style.display = "";
                    const pauseBtnEl = document.getElementById("btn-patcher-pause");
                    if (pauseBtnEl) pauseBtnEl.style.display = "";
                    const info = e.phase === "downloading"
                        ? this.t("patcher_prog_parts", [String(e.parts_done), String(e.parts_total), String(pct)])
                        : e.phase === "scanning"
                        ? this.t("patcher_prog_scanning", [String(e.parts_done), String(e.parts_total), String(e.files_done)])
                        : this.t("patcher_prog_files", [String(e.files_done), String(e.files_total), String(pct)]);
                    const fileShort = e.current_file.length > 55 ? "..." + e.current_file.slice(-52) : e.current_file;
                    if (detail) detail.textContent = info + " — " + fileShort;
                    if (e.phase === "scanning" && e.parts_done === e.parts_total) {
                        this.log(this.t("log_patcher_scan_complete", [String(e.files_done), String(e.parts_total)]));
                    }
                    if (e.phase === "installing" && e.files_done > 0 && e.files_done % 50 === 0) {
                        this.log(this.t("log_patcher_installing_progress", [String(e.files_done), String(e.files_total), String(pct)]));
                    }
                    if (pipeBar) pipeBar.style.width = pct + "%";
                    if (pipeLabel) pipeLabel.textContent = this.t("dash_pipe_patching", [info]);
                    this.updateProgress(pct, this.t("dash_pipe_patching", [info]));
                    if (this.patchJob) {
                        this.patchJob.progress = pct;
                        this.updateJobUI(this.patchJob, "running", pct, info);
                    }
                    if (speedEl && e.speed_bps) {
                        const mb = (e.speed_bps / 1048576).toFixed(1);
                        speedEl.textContent = `${mb} MB/s`;
                    }
                }
            });

            // Per-worker bars (appear/disappear like HyddwnLauncher)
            listen("patch-worker", (event: any) => {
                const e = event.payload as { worker_id: number; phase: string; file_name: string; parts_done: number; parts_total: number; };
                const barsEl = document.getElementById("patcher-bars");
                if (!barsEl) return;
                const id = e.worker_id;
                const fileShort = e.file_name.length > 50
                    ? "..." + e.file_name.slice(-47) : e.file_name;
                if (e.phase === "done" || e.phase === "error") {
                    const bar = this.workerBars.get(id);
                    if (bar) {
                        bar.style.opacity = "0";
                        bar.style.transition = "opacity 0.4s";
                        setTimeout(() => { bar.remove(); }, 400);
                        this.workerBars.delete(id);
                    }
                } else {
                    let bar = this.workerBars.get(id);
                    if (!bar) {
                        bar = document.createElement("div");
                        bar.style.cssText = "display:flex;align-items:center;gap:6px;padding:2px 0;animation:fadeIn 0.2s";
                        const nameEl = document.createElement("span");
                        nameEl.className = "wbar-name";
                        nameEl.style.cssText = "font-size:0.7rem;color:var(--text-muted);width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex-shrink:0";
                        const track = document.createElement("div");
                        track.style.cssText = "flex:1;height:6px;background:var(--bg-input);border-radius:3px;overflow:hidden;position:relative";
                        const fill = document.createElement("div");
                        fill.className = "wbar-fill";
                        fill.style.cssText = "position:absolute;top:0;height:100%;background:var(--accent-cyan);border-radius:3px;width:0%;transition:width 0.15s";
                        const phaseEl = document.createElement("span");
                        phaseEl.className = "wbar-phase";
                        phaseEl.style.cssText = "font-size:0.65rem;color:var(--text-muted);width:90px;text-align:right;flex-shrink:0";
                        track.appendChild(fill);
                        bar.appendChild(nameEl);
                        bar.appendChild(track);
                        bar.appendChild(phaseEl);
                        barsEl.appendChild(bar);
                        this.workerBars.set(id, bar);
                    }
                    const nameEl = bar.querySelector(".wbar-name") as HTMLElement;
                    const phaseEl = bar.querySelector(".wbar-phase") as HTMLElement;
                    const fill = bar.querySelector(".wbar-fill") as HTMLElement;
                    if (nameEl) nameEl.textContent = fileShort;
                    if (e.phase === "assembling") {
                        const pct = e.parts_total > 0 ? Math.round(e.parts_done / e.parts_total * 100) : 0;
                        if (fill) { fill.style.animation = "none"; fill.style.width = pct + "%"; }
                        if (phaseEl) phaseEl.textContent = this.t("patcher_worker_installing", [String(e.parts_done), String(e.parts_total)]);
                        if (e.parts_done === 1) this.log(this.t("log_patcher_installing_file", [fileShort]));
                    } else {
                        if (fill) { fill.style.animation = "patcher-sweep 1.5s linear infinite"; fill.style.width = "40%"; }
                        if (phaseEl) phaseEl.textContent = this.t("patcher_worker_downloading");
                    }
                }
            });
        });
    }

    async runPatcher(gamePath: string, forceRepair: boolean, verifyOnly = false, only: string[] | null = null): Promise<boolean> {
        const statusEl = document.getElementById("patcher-status");
        const wrap = document.getElementById("patcher-progress-wrap");
        const bar = document.getElementById("patcher-progress-bar");
        const detail = document.getElementById("patcher-progress-detail");
        const pipeCard = document.getElementById("dash-pipe-card");
        const stopBtn = document.getElementById("btn-patcher-stop");
        const setText = (msg: string, ok?: boolean) => {
            if (statusEl) { statusEl.textContent = msg; statusEl.style.color = ok === false ? "var(--accent-neon)" : ok === true ? "var(--accent-cyan)" : "var(--text-muted)"; }
        };
        if (this.patchBusy) { setText(this.t("patcher_err_busy"), false); return false; }
        const busyToken = this.setPatchBusy(true);
        if (this.config.patcher_focus_while_patching) {
            document.querySelector('.nav-item[data-tab="patcher"]')?.dispatchEvent(new Event('click'));
        }
        const job = this.startPatchJob(gamePath, forceRepair ? "patcher_repairing" : verifyOnly ? "patcher_verifying" : "patcher_patching");
        let jobError: string | null = null;
        if (pipeCard) pipeCard.style.display = "";
        if (wrap) wrap.style.display = "block";
        if (bar) bar.style.width = "0%";
        if (detail) detail.textContent = this.t("patcher_starting");
        if (stopBtn) stopBtn.style.display = "";
        this.setPatchPaused(false);
        const pauseBtn = document.getElementById("btn-patcher-pause");
        if (pauseBtn) pauseBtn.style.display = "";
        setText(forceRepair ? this.t("patcher_repairing") : this.t("patcher_patching"));
        this.log(forceRepair ? this.t("log_patcher_start_repair") : this.t("log_patcher_start_patch"));
        try {
            const maxWorkers = this.config.patcher_max_workers ?? 10;
            const parallelOps = this.config.parallel_ops ?? true;
            if (!this.launcherSession) {
                const msg = this.t("patcher_err_login_first");
                if (wrap) wrap.style.display = "none";
                if (pipeCard) pipeCard.style.display = "none";
                if (stopBtn) stopBtn.style.display = "none";
                this.setPatchPaused(false, true);
                setText(msg, false);
                this.log(`${this.t("log_tag_patcher")} ${msg}`, "warn");
                this.finishPatchJob(job, msg);
                this.switchToLauncherTab();
                return false;
            }
            await this.loadSharedConfig();
            const res = await invoke("patch_game_files", {
                gamePath, maxWorkers, forceRepair, verify: verifyOnly, parallelOps,
                ignore: this.sharedConfig.ignore, session: this.launcherSession,
                prePatchCmd: this.sharedConfig.hooks.before_patch || null,
                postPatchCmd: this.sharedConfig.hooks.after_patch || null,
                only: only && only.length ? only : null,
                profileId: this.activeProfileId || null,
                profileName: this.activeProfileName() || null,
            }) as any;
            this.keepRefreshedSession(res.session);
            if (wrap) wrap.style.display = "none";
            if (pipeCard) pipeCard.style.display = "none";
            if (stopBtn) stopBtn.style.display = "none";
            this.setPatchPaused(false, true);
            if (res.managed_version) {
                const localEl = document.getElementById("patcher-version-local");
                if (localEl) localEl.textContent = String(res.managed_version);
            }
            if (res.needs_elevation) {
                setText(this.t("patcher_needs_admin"), false);
                this.log(this.t("log_patcher_perm_denied"));
                jobError = this.t("patcher_needs_admin");
                await invoke("request_elevation");
            } else if (res.ok) {
                const msg = res.patched === 0
                    ? this.t("log_patcher_up_to_date", [String(res.managed_version ?? "?")])
                    : this.t("patcher_patched_files", [String(res.patched), String(res.managed_version ?? "?")]);
                setText(msg, true);
                this.log(msg);
                this.finishPatchJob(job, null, msg);
            } else if (res.message) {
                setText(res.message, true);
                this.log(res.message);
                this.finishPatchJob(job, null, res.message);
            } else {
                const errs = (res.errors ?? []).slice(0, 3).join("; ");
                setText(this.t("patcher_errors", [errs]), false);
                this.log(this.t("patcher_errors", [errs]));
                jobError = this.t("patcher_errors", [errs]);
            }
        } catch(e) {
            e = this.errWithSession(e);
            // Another patch/scan owns the install: leave its progress, Stop and
            // Pause controls alone.
            if (String(e) === "patch_busy") {
                setText(this.t("patcher_err_busy"), false);
                this.finishPatchJob(job, this.t("patcher_err_busy"));
                return false;
            }
            jobError = this.cleanErr(e);
            if (wrap) wrap.style.display = "none";
            if (pipeCard) pipeCard.style.display = "none";
            if (stopBtn) stopBtn.style.display = "none";
            this.setPatchPaused(false, true);
            if (this.isReloginError(e)) {
                setText(this.t("launcher_session_expired"), false);
                this.finishPatchJob(job, jobError);
                this.switchToLauncherTab();
                await this.promptRelogin(this.cleanErr(e));
                return false;
            }
            const errStr = String(e).toLowerCase();
            if (errStr.includes("access is denied") || errStr.includes("permissiondenied") || errStr.includes("permission denied")) {
                setText(this.t("patcher_needs_admin"), false);
                this.log(this.t("log_patcher_perm_denied"));
                await invoke("request_elevation");
            } else {
                setText(this.t("patcher_failed", [String(e)]), false);
                this.log(this.t("msg_error_fmt", [String(e)]));
            }
        } finally {
            this.finishPatchJob(job, jobError);
            this.releasePatchBusy(busyToken);
        }
        return jobError === null;
    }

    /** Adds a running "Game patch" entry to Jobs and Activity for one patcher run. */
    private startPatchJob(gamePath: string, labelKey: string): JobEntry {
        const job: JobEntry = {
            id: Date.now() + Math.random(),
            type: "patch",
            input: gamePath,
            output: gamePath,
            status: "running",
            progress: 0,
            log: "",
        };
        this.jobs.push(job);
        this.renderJob(job);
        document.getElementById("jobs-empty-msg")?.classList.add("hidden");
        const badge = document.getElementById("jobs-count-badge");
        if (badge) badge.textContent = `(${this.jobs.length})`;
        const row = document.getElementById(`job-${job.id}`);
        if (row) {
            row.className = "job-row running";
            // A patch is started from the Patcher tab, never re-run from the queue.
            row.querySelector(`[data-job-run="${job.id}"]`)?.remove();
        }
        this.updateJobUI(job, "running", 0, this.t(labelKey));
        this.addActivity(this.t("activity_patch_started", [gamePath]));
        this.patchJob = job;
        return job;
    }

    /** Marks a patch job done or failed (once) and clears the top progress bar. */
    private finishPatchJob(job: JobEntry, error: string | null, msg?: string) {
        if (job.status !== "running") return;
        job.status = error ? "error" : "done";
        this.updateJobUI(job, job.status, error ? job.progress : 100, error ?? msg ?? this.t("jobs_completed"));
        const row = document.getElementById(`job-${job.id}`);
        if (row) row.className = `job-row ${job.status}`;
        this.addActivity(error ? this.t("activity_patch_failed", [error]) : this.t("activity_patch_done", [msg ?? this.t("jobs_completed")]));
        if (this.patchJob === job) this.patchJob = null;
        this.updateProgress(0, "");
    }

    /** Enqueues up to 12 concurrent mod-sync worker jobs in the Jobs tab and runs `fn` over `items`. */
    private async runModSyncPool<T>(
        label: string,
        items: T[],
        nameOf: (item: T) => string,
        fn: (item: T) => Promise<void>,
        shouldStop?: () => boolean,
    ): Promise<void> {
        if (items.length === 0) return;
        const nWorkers = Math.min(12, items.length);
        const workerJobs: JobEntry[] = [];
        for (let w = 0; w < nWorkers; w++) {
            const job: JobEntry = {
                id: Date.now() + Math.floor(Math.random() * 100000) + w,
                type: "mod-sync",
                input: `${label} #${w + 1}`,
                output: "",
                status: "running",
                progress: 0,
                log: "",
            };
            this.jobs.push(job);
            this.renderJob(job);
            const row = document.getElementById(`job-${job.id}`);
            if (row) {
                row.className = "job-row running";
                row.querySelector(`[data-job-run="${job.id}"]`)?.remove();
            }
            this.updateJobUI(job, "running", 0, this.t("patcher_starting"));
            workerJobs.push(job);
        }
        document.getElementById("jobs-empty-msg")?.classList.add("hidden");
        const badge = document.getElementById("jobs-count-badge");
        if (badge) badge.textContent = `(${this.jobs.length})`;

        let nextIdx = 0;
        let finished = 0;
        const workers = workerJobs.map(async (job) => {
            try {
                while (nextIdx < items.length && !(shouldStop && shouldStop())) {
                    const idx = nextIdx++;
                    const item = items[idx];
                    const itemName = nameOf(item);
                    const pct = Math.round((finished / items.length) * 100);
                    this.updateJobUI(job, "running", pct, `${finished + 1}/${items.length}: ${itemName}`);
                    this.renderUotiaraStatus(`${finished + 1}/${items.length} (${itemName})`, finished, items.length);
                    await fn(item);
                    finished++;
                }
                job.status = "done";
                this.updateJobUI(job, "done", 100, this.t("jobs_completed"));
                const row = document.getElementById(`job-${job.id}`);
                if (row) row.className = "job-row done";
            } catch (e) {
                job.status = "error";
                this.updateJobUI(job, "error", job.progress, String(e));
                const row = document.getElementById(`job-${job.id}`);
                if (row) row.className = "job-row error";
            }
        });
        await Promise.all(workers);
    }

    /** Clear the busy state only if `token`'s run is the one that set it. */
    private releasePatchBusy(token: number) {
        if (this.patchBusy && this.patchBusyOwner === token) this.setPatchBusy(false);
    }

    /** Disable every button that starts a patch/scan while one runs. Returns
     *  the owner token for a `true` call (pass it to releasePatchBusy). */
    private setPatchBusy(busy: boolean): number {
        this.patchBusy = busy;
        this.patchBusyOwner = busy ? ++this.patchBusySeq : 0;
        for (const id of ["btn-patcher-patch", "btn-patcher-repair", "btn-patcher-scan", "btn-scan-patch-selected", "btn-patcher-force-repair"]) {
            const b = document.getElementById(id) as HTMLButtonElement | null;
            if (b) b.disabled = busy;
        }
        return this.patchBusyOwner;
    }



    /** Load the shared hooks/ignore config once (migrates old GUI values on first run). */
    private loadSharedConfig(): Promise<void> {
        if (!this.sharedConfigLoaded) {
            this.sharedConfigLoaded = invoke<SharedConfig>("shared_config_load").then(cfg => {
                this.sharedConfig = { ignore: cfg?.ignore ?? [], hooks: cfg?.hooks ?? {} };
            }).catch(e => {
                this.log(this.t("log_shared_config_failed", [String(e)]), "warn");
            });
        }
        return this.sharedConfigLoaded;
    }

    private async saveSharedConfig() {
        try {
            await invoke("shared_config_save", { config: this.sharedConfig });
        } catch (e) {
            this.log(this.t("log_shared_config_failed", [String(e)]), "warn");
        }
    }

    private activeProfileName(): string {
        return this.launcherProfiles.find(p => p.id === this.activeProfileId)?.name ?? "";
    }

    /** Reflect the pause state on the Pause/Resume button (optionally hiding it). */
    private setPatchPaused(paused: boolean, hide = false) {
        this.patchPaused = paused;
        const btn = document.getElementById("btn-patcher-pause");
        if (!btn) return;
        btn.textContent = this.t(paused ? "patcher_resume" : "patcher_pause");
        if (hide) btn.style.display = "none";
        else if (paused) btn.style.display = "";
    }

    private formatBytes(n: number): string {
        if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GB`;
        if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
        if (n >= 1024) return `${(n / 1024).toFixed(0)} KB`;
        return `${n} B`;
    }

    /** Scan the install and list the files that need updating, with checkboxes. */
    private async scanPatchFiles(gamePath: string) {
        const statusEl = document.getElementById("patcher-status");
        const panel = document.getElementById("patcher-scan-panel");
        const list = document.getElementById("patcher-scan-list");
        const setText = (msg: string, ok?: boolean) => {
            if (statusEl) { statusEl.textContent = msg; statusEl.style.color = ok === false ? "var(--accent-neon)" : ok === true ? "var(--accent-cyan)" : "var(--text-muted)"; }
        };
        if (!this.launcherSession) { setText(this.t("patcher_err_login_first"), false); return; }
        if (this.patchBusy) { setText(this.t("patcher_err_busy"), false); return; }
        const busyToken = this.setPatchBusy(true);
        let busyRejected = false;
        this.scanRunning = true;
        const stopBtn = document.getElementById("btn-patcher-stop");
        if (stopBtn) stopBtn.style.display = "";
        setText(this.t("patcher_scanning_files"));
        this.log(this.t("log_patcher_scan_start", [gamePath]));
        try {
            await this.loadSharedConfig();
            const res = await invoke("patch_scan", {
                gamePath, verify: false, maxWorkers: this.config.patcher_max_workers ?? 10,
                ignore: this.sharedConfig.ignore, session: this.launcherSession,
                profileId: this.activeProfileId || null,
            }) as { need: NeedItem[]; session?: any; cancelled?: boolean };
            this.keepRefreshedSession(res.session);
            if (res.cancelled) {
                setText(this.t("patcher_scan_cancelled"), false);
                this.log(this.t("patcher_scan_cancelled"));
                panel?.classList.add("hidden");
                return;
            }
            const need = res.need ?? [];
            if (need.length === 0) {
                setText(this.t("patcher_up_to_date"), true);
                this.log(this.t("patcher_up_to_date"));
                panel?.classList.add("hidden");
                return;
            }
            if (list) {
                list.innerHTML = "";
                for (const item of need) {
                    const row = document.createElement("label");
                    row.className = "patcher-scan-row";
                    const cb = document.createElement("input");
                    cb.type = "checkbox";
                    cb.checked = true;
                    cb.dataset.path = item.path;
                    cb.dataset.size = String(item.size);
                    cb.addEventListener("change", () => this.updateScanSummary());
                    row.appendChild(cb);
                    row.appendChild(elText("span", "patcher-scan-path", item.path));
                    row.appendChild(elText("span", "patcher-scan-reason", this.scanReasonText(item.reason)));
                    row.appendChild(elText("span", "patcher-scan-size", this.formatBytes(item.size)));
                    list.appendChild(row);
                }
            }
            panel?.classList.remove("hidden");
            this.updateScanSummary();
            setText(this.t("patcher_scan_found", [String(need.length)]), false);
            this.log(this.t("patcher_scan_found", [String(need.length)]));
        } catch (e) {
            if (String(e) === "patch_busy") {
                // Another patch/scan owns the install: leave its Stop button alone.
                busyRejected = true;
                setText(this.t("patcher_err_busy"), false);
            } else {
                setText(this.t("patcher_check_failed", [String(e)]), false);
                this.log(this.t("msg_error_fmt", [String(e)]), "error");
            }
        } finally {
            if (stopBtn && !busyRejected) stopBtn.style.display = "none";
            this.scanRunning = false;
            this.releasePatchBusy(busyToken);
        }
    }

    private scanReasonText(reason: string): string {
        const map: Record<string, string> = {
            "New": "scan_reason_new",
            "Size changed": "scan_reason_size",
            "Content changed": "scan_reason_content",
            "Re-download": "scan_reason_redownload",
        };
        return map[reason] ? this.t(map[reason]) : reason;
    }

    private setScanSelection(checked: boolean) {
        document.querySelectorAll<HTMLInputElement>("#patcher-scan-list input[type=checkbox]").forEach(cb => { cb.checked = checked; });
        this.updateScanSummary();
    }

    private updateScanSummary() {
        const boxes = Array.from(document.querySelectorAll<HTMLInputElement>("#patcher-scan-list input[type=checkbox]"));
        const sel = boxes.filter(cb => cb.checked);
        const bytes = sel.reduce((sum, cb) => sum + (parseInt(cb.dataset.size || "0", 10) || 0), 0);
        const el = document.getElementById("patcher-scan-summary");
        if (el) el.textContent = this.t("patcher_scan_selected", [String(sel.length), String(boxes.length), this.formatBytes(bytes)]);
    }

    /** Detect every install on this PC, check each against Nexon, and list them in `panelId`. */
    private async checkAllInstalls(panelId: string) {
        const panel = document.getElementById(panelId);
        if (!panel) return;
        panel.classList.remove("hidden");
        panel.innerHTML = "";
        panel.appendChild(elText("div", "installs-note", this.t("installs_checking")));
        this.log(this.t("log_installs_checking"));
        const extra = [
            this.config.patcher_game_path,
            (document.getElementById("launcher-client-dir") as HTMLInputElement | null)?.value?.trim() ?? "",
            ...this.launcherProfiles.map(p => p.client_dir || ""),
        ].filter(Boolean);
        try {
            const res = await invoke("patch_check_all_installs", {
                extra, session: this.launcherSession || null, profileId: this.activeProfileId || null,
            }) as { folders: InstallStatus[]; session?: any };
            this.keepRefreshedSession(res.session);
            this.renderInstalls(panel, res.folders ?? []);
        } catch (e) {
            panel.innerHTML = "";
            panel.appendChild(elText("div", "installs-note", this.t("msg_error_fmt", [String(e)])));
            this.log(this.t("msg_error_fmt", [String(e)]), "error");
        }
    }

    private renderInstalls(panel: HTMLElement, folders: InstallStatus[]) {
        panel.innerHTML = "";
        const head = document.createElement("div");
        head.className = "installs-head";
        head.appendChild(elText("span", "", this.t("installs_title", [String(folders.length)])));
        const close = elText("button", "tab-btn", this.t("btn_close"));
        close.addEventListener("click", () => panel.classList.add("hidden"));
        head.appendChild(close);
        panel.appendChild(head);
        if (folders.length === 0) {
            panel.appendChild(elText("div", "installs-note", this.t("installs_none")));
            return;
        }
        for (const f of folders) {
            const row = document.createElement("div");
            row.className = "installs-row";
            const status = f.error
                ? (this.launcherSession ? this.t("installs_status_error") : this.t("installs_status_login"))
                : f.update_available ? this.t("installs_status_update") : this.t("installs_status_ok");
            const cls = f.error ? "unknown" : f.update_available ? "update" : "ok";
            const badge = elText("span", `installs-badge ${cls}`, status);
            if (f.error) badge.title = f.error;
            row.appendChild(badge);
            row.appendChild(elText("span", "installs-path", f.path));
            const patchBtn = elText("button", "tab-btn", this.t("installs_use_patch"));
            patchBtn.addEventListener("click", () => {
                const el = document.getElementById("patcher-game-path") as HTMLInputElement | null;
                if (el) el.value = f.path;
                this.config.patcher_game_path = f.path;
                this.saveConfig();
                this.log(this.t("log_installs_selected_patch", [f.path]));
                document.querySelector('.nav-item[data-tab="patcher"]')?.dispatchEvent(new Event('click'));
            });
            row.appendChild(patchBtn);
            const launchBtn = elText("button", "tab-btn", this.t("installs_use_launch"));
            launchBtn.disabled = !f.client_dir;
            launchBtn.addEventListener("click", () => {
                const el = document.getElementById("launcher-client-dir") as HTMLInputElement | null;
                if (el) el.value = f.client_dir;
                this.showLaunchFolder();
                this.log(this.t("log_installs_selected_launch", [f.client_dir]));
                document.querySelector('.nav-item[data-tab="launcher"]')?.dispatchEvent(new Event('click'));
            });
            row.appendChild(launchBtn);
            panel.appendChild(row);
        }
    }

    // ── News (Dashboard) ────────────────────────────────────────────────────

    private setupNews() {
        document.getElementById("btn-news-refresh")?.addEventListener("click", () => this.refreshNews());
        this.refreshNews();
    }

    private async refreshNews() {
        const list = document.getElementById("dash-news-list");
        if (!list) return;
        let items: NewsItem[];
        try {
            items = await invoke<NewsItem[]>("fetch_news");
        } catch (e) {
            // Failures are a quiet log line; keep whatever is shown.
            this.log(this.t("log_news_failed", [String(e)]), "warn");
            if (!list.querySelector(".news-item")) {
                list.innerHTML = "";
                list.appendChild(elText("div", "activity-item no-activity", this.t("news_unavailable")));
            }
            return;
        }
        list.innerHTML = "";
        if (!items || items.length === 0) {
            list.appendChild(elText("div", "activity-item no-activity", this.t("news_empty")));
            return;
        }
        for (const n of items.slice(0, 12)) {
            const row = document.createElement("div");
            row.className = "news-item" + (n.maintenance ? " maintenance" : "");
            row.tabIndex = 0;
            row.title = n.summary || n.title;
            const meta = document.createElement("div");
            meta.className = "news-meta";
            const d = n.date ? new Date(n.date) : null;
            meta.appendChild(elText("span", "news-date", d && !isNaN(d.getTime()) ? d.toLocaleDateString() : n.date));
            meta.appendChild(elText("span", "news-cat", n.maintenance ? this.t("news_maintenance") : n.category));
            row.appendChild(meta);
            row.appendChild(elText("div", "news-title", n.title));
            const openIt = () => {
                if (!n.url) return;
                invoke("open_external_url", { url: n.url }).catch(e => this.log(this.t("msg_error_fmt", [String(e)]), "warn"));
            };
            row.addEventListener("click", openIt);
            row.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openIt(); });
            list.appendChild(row);
        }
    }

    private setupDashboard() {
        const pollStats = async () => {
            try {
                const info = await invoke("get_system_info") as {
                    cpu_usage: number; memory_used_mb: number; memory_total_mb: number;
                    net_down_kbps: number; net_up_kbps: number; net_link_max_kbps: number;
                    disk_used_gb: number; disk_total_gb: number;
                };
                const set = (id: string, text: string) => { const el = document.getElementById(id); if (el) el.textContent = text; };

                this.setGauge("cpu-arc", info.cpu_usage);
                set("cpu-val", `${info.cpu_usage.toFixed(1)}%`);

                const memPct = info.memory_total_mb > 0 ? (info.memory_used_mb / info.memory_total_mb) * 100 : 0;
                this.setGauge("mem-arc", memPct);
                set("mem-val", `${info.memory_used_mb} / ${info.memory_total_mb} MB`);

                const diskPct = info.disk_total_gb > 0 ? (info.disk_used_gb / info.disk_total_gb) * 100 : 0;
                this.setGauge("disk-arc", diskPct);
                set("disk-val", `${info.disk_used_gb.toFixed(0)} / ${info.disk_total_gb.toFixed(0)} GB`);

                const totalNetKbps = info.net_down_kbps + info.net_up_kbps;
                const linkMax = info.net_link_max_kbps > 0 ? info.net_link_max_kbps : 100_000;
                const netPct = Math.min(100, (totalNetKbps / linkMax) * 100);
                this.setGauge("net-arc", netPct);
                const fmt = (kbps: number) => kbps >= 1024 ? `${(kbps/1024).toFixed(1)} MB/s` : `${kbps} KB/s`;
                set("net-val", `↓${fmt(info.net_down_kbps)} ↑${fmt(info.net_up_kbps)}`);
            } catch (_) {}
        };
        setTimeout(() => { pollStats(); setInterval(pollStats, 2000); }, 1800);
        this.refreshModsList();
        this.setupModsActions();
    }

    /** Reflect modBrowserMode in the Mods tab: toggle buttons + online toolbar. */
    private syncModsViewUI() {
        const remote = this.modBrowserMode === 'remote';
        document.getElementById("btn-mods-view-local")?.classList.toggle("active", !remote);
        document.getElementById("btn-mods-view-online")?.classList.toggle("active", remote);
        const toolbar = document.getElementById("mods-online-toolbar");
        if (toolbar) toolbar.style.display = remote ? "" : "none";
        document.getElementById("mods-list")?.classList.toggle("mods-files-disabled", !remote && this.config.mod_install_mod_files === false);
        this.renderSiteAccount();
    }

    /** Show the in-app API's state on the Mods tab badge. */
    private async refreshApiBadge() {
        const badge = document.getElementById("mods-api-badge");
        if (!badge) return;
        try {
            const port = await invoke<number>("get_api_port");
            badge.textContent = port > 0 ? `API :${port}` : this.t("api_badge_off");
            badge.classList.toggle("api-badge-off", port === 0);
        } catch (_) {
            badge.style.display = "none";
        }
    }

    /** True when an enabled .mod declares the `launch_all` GUI capability in its [ui] table. */
    private async modsSupportMulticlient(): Promise<boolean> {
        try {
            return await invoke("mods_ui_feature", {
                feature: "launch_all",
                modFilesEnabled: this.config.mod_install_mod_files !== false,
                gamePath: (this.config.patcher_game_path || "").trim() || null,
            }) as boolean;
        } catch (e) { this.log(this.t("log_mods_feature_failed", [String(e)]), "warn"); return false; }
    }

    /** Launch All only makes sense with an enabled multi-client mod installed. */
    private async updateLaunchAllVisibility() {
        const btn = document.getElementById("btn-launcher-launch-all");
        if (!btn) return;
        btn.classList.toggle("hidden", !(await this.modsSupportMulticlient()));
    }

    /** Write .mod parse/read errors shown in the Mods list to the Logs console.
     *  Called when the Mods tab opens (and on refresh while it is open) so a bad
     *  .mod is visible in the console, not only in its list row. */
    private logModParseErrors() {
        document.querySelectorAll("#mods-list .mod-item-err").forEach(el => {
            const row = el.closest(".mod-item");
            const name = row?.querySelector(".mod-item-name")?.textContent || "mod";
            const message = el.textContent || "";
            const key = name + "|" + message;
            if (!message || this.modParseWarned.has(key)) return;
            this.modParseWarned.add(key);
            this.log(this.t("log_mod_parse_failed", [name, message]), "error");
        });
    }

    private async refreshModsList() {
        this.syncModsViewUI();
        this.updateModsProfileTarget();
        if (this.modBrowserMode === 'remote') {
            await this.refreshRemoteMods();
            return;
        }
        const list  = document.getElementById("mods-list");
        const empty = document.getElementById("mods-empty");
        const path  = document.getElementById("mods-path");
        if (!list) return;
        list.classList.toggle("mods-files-disabled", this.config.mod_install_mod_files === false);
        const clearRows = () => list.querySelectorAll(".mod-item, .mod-group, .mods-subhead").forEach(el => el.remove());
        clearRows();
        if (empty) { empty.textContent = this.t("mods_empty_local"); empty.style.display = ""; }
        try {
            const dir  = await invoke("get_mods_dir") as string;
            const mods = await invoke("list_mod_files") as LocalMod[];
            if (this.modBrowserMode !== 'local') return; // switched views while loading
            if (path) path.textContent = dir;
            clearRows();
            if (empty) empty.style.display = mods.length === 0 ? "" : "none";

            const siteIdOf = (m: LocalMod): number | null => {
                const hit = m.file.match(/^MOD(\d{4})/i) || (m.name || "").match(/^MOD(\d{4})/i);
                return hit ? parseInt(hit[1], 10) : null;
            };
            // A mod installed from the website catalog carries the website tag and
            // "Synced from mabipatcher catalog" in its generated description.
            const isSiteMod = (m: LocalMod): boolean => {
                if (siteIdOf(m) === null) return false;
                return (m.tags ?? []).some(tg => tg.toLowerCase() === "website")
                    || /^Synced from mabipatcher catalog/i.test(m.description ?? "")
                    || /^MOD\d{4}\b/i.test(m.file);
            };
            // The site catalog groups mods by package: uotiara (data mods) and
            // uiscias (Uiscia's mods). Installed .mod files do not store the package,
            // so map the MOD#### id through the loaded catalog, else fall back to the
            // catalog's id ranges (uotiara 1..999, uiscias 1000+).
            const packageOf = (m: LocalMod): string => {
                const id = siteIdOf(m);
                if (id === null) return "website";
                const cat = this.webModCatalog?.find(w => w.id === id);
                if (cat?.package === "uotiara" || cat?.package === "uiscias") return cat.package;
                return id >= 1000 ? "uiscias" : "uotiara";
            };

            // Build one .mod row (same layout as before); afterToggled updates its group.
            const buildRow = (m: LocalMod, afterToggled?: () => void): { el: HTMLElement; sw?: HTMLInputElement } => {
                if (m.error) {
                    const e = elText("div", "mod-item");
                    e.append(elText("span", "mod-item-name", m.file), elText("span", "mod-item-err", m.error));
                    return { el: e };
                }
                // .mod metadata is user-supplied: build rows with textContent only.
                const el = document.createElement("details");
                el.className = "mod-item";
                el.classList.toggle("mod-disabled", !m.enabled);
                const summary = document.createElement("summary");
                summary.className = "mod-item-header";
                summary.append(elText("span", "mod-item-name", m.name));
                const countEl = elText("span", "mod-item-count", "");
                const updateCount = () => {
                    const enabledCount = m.items.filter(it => it.enabled).length;
                    const label = enabledCount < m.items.length ? enabledCount + "/" + m.items.length : String(m.items.length);
                    countEl.textContent = this.t("mods_item_count", [label]);
                };
                updateCount();
                summary.append(countEl);
                if (m.is_public) summary.append(elText("span", "mod-item-badge-pub", this.t("mod_public")));

                const swLabel = document.createElement("label");
                swLabel.className = "switch switch-sm mod-item-switch";
                swLabel.dataset.tooltip = "tooltip_mod_quick_toggle";
                swLabel.addEventListener("click", e => e.stopPropagation());
                const swInput = document.createElement("input");
                swInput.type = "checkbox";
                swInput.checked = m.enabled;
                const swSlider = document.createElement("span");
                swSlider.className = "slider";
                swLabel.append(swInput, swSlider);
                swInput.addEventListener("change", async () => {
                    swInput.disabled = true;
                    try {
                        await invoke("set_mod_enabled", { file: m.file, enabled: swInput.checked });
                        m.enabled = swInput.checked;
                        el.classList.toggle("mod-disabled", !m.enabled);
                        if (m.mod_type === "runtime" || m.mod_type === "hybrid") {
                            await invoke("sync_runtime_mod_patches", { modFilesEnabled: this.config.mod_install_mod_files !== false });
                        }
                        const idMatch = m.file.match(/^MOD(\d{4})/i) || m.name.match(/^MOD(\d{4})/i);
                        if (idMatch) {
                            const numId = parseInt(idMatch[1], 10);
                            await this.mirrorToUotiara(numId, swInput.checked);
                        }
                        void this.updateLaunchAllVisibility();
                        this.scheduleApplyMods();
                        afterToggled?.();
                    } catch (err) {
                        swInput.checked = m.enabled;
                        this.log(this.t("mods_toggle_failed", [m.name, String(err)]), "error");
                    } finally {
                        swInput.disabled = false;
                    }
                });
                summary.append(swLabel);
                el.append(summary);

                const body = elText("div", "mod-item-body");
                const actions = elText("div", "mod-actions-row");
                const btn = elText("button", "tab-btn mod-apply-btn", this.t("mod_apply"));
                btn.addEventListener("click", async () => {
                    await this.applyModFromDashboard(dir + "/" + m.file, m.mod_type);
                });
                actions.append(btn);
                if (isTauri()) {
                    const up = elText("button", "tab-btn", this.t("mods_upload"));
                    up.dataset.tooltip = "tooltip_mods_upload";
                    up.addEventListener("click", async () => {
                        if (!this.siteAccount) await this.refreshSiteAccount();
                        if (!this.siteAccount) { this.log(this.t("mods_upload_signin"), "warn"); return; }
                        up.disabled = true;
                        try {
                            const status = await invoke("site_upload_mod", {
                                path: dir + "/" + m.file, title: m.name, creator: m.author ?? "",
                                description: m.description ?? "", version: m.version ?? "", category: (m.tags ?? [])[0] ?? "",
                            }) as string;
                            this.log(this.t(status === "pending" ? "log_mods_uploaded_pending" : "log_mods_uploaded", [m.name]), "success");
                        } catch (e) {
                            this.log(this.t("log_mods_upload_failed", [m.name, String(e)]), "error");
                        } finally {
                            up.disabled = false;
                        }
                    });
                    actions.append(up);
                }
                const mkToggleAll = (target: boolean, label: string) => {
                    const b = elText("button", "tab-btn", label) as HTMLButtonElement;
                    b.addEventListener("click", async () => {
                        b.disabled = true;
                        const cbs = el.querySelectorAll<HTMLInputElement>(".mod-sub-item input[type=checkbox]");
                        for (let i = 0; i < m.items.length; i++) {
                            const it = m.items[i];
                            if (it.enabled === target) continue;
                            try { await invoke("set_mod_item_enabled", { file: m.file, kind: it.kind, name: it.name, enabled: target }); it.enabled = target; if (cbs[i]) cbs[i].checked = target; }
                            catch (e) { this.log(this.t("mods_toggle_failed", [it.name, String(e)]), "error"); }
                        }
                        updateCount();
                        void this.updateLaunchAllVisibility();
                        if (m.enabled && (m.mod_type === "runtime" || m.mod_type === "hybrid")) {
                            await invoke("sync_runtime_mod_patches", { modFilesEnabled: this.config.mod_install_mod_files !== false }).catch(() => {});
                        }
                        b.disabled = false;
                    });
                    return b;
                };
                actions.append(mkToggleAll(true, "Select all"));
                actions.append(mkToggleAll(false, "Select none"));
                body.append(actions);

                const byline = [m.version, m.author].filter(Boolean) as string[];
                const meta = elText("div", "mod-item-meta", byline.join(" · "));
                for (const tag of m.tags ?? []) meta.append(elText("span", "mod-tag", tag));
                body.append(meta);
                if (m.description) body.append(elText("div", "mod-item-desc", m.description));

                // One toggle per inner mod (AOB patch or file op); persists into the .mod.
                for (const it of m.items) {
                    const row = elText("label", "mod-sub-item") as HTMLLabelElement;
                    const cb = document.createElement("input");
                    cb.type = "checkbox";
                    cb.checked = it.enabled;
                    cb.addEventListener("change", async () => {
                        cb.disabled = true;
                        try {
                            await invoke("set_mod_item_enabled", { file: m.file, kind: it.kind, name: it.name, enabled: cb.checked });
                            it.enabled = cb.checked;
                            updateCount();
                            void this.updateLaunchAllVisibility();
                            if (m.enabled && it.kind === "patch") {
                                await invoke("sync_runtime_mod_patches", { modFilesEnabled: this.config.mod_install_mod_files !== false }).catch(() => {});
                            }
                        } catch (e) {
                            cb.checked = it.enabled;
                            this.log(this.t("mods_toggle_failed", [it.name, String(e)]), "error");
                        } finally {
                            cb.disabled = false;
                        }
                    });
                    row.append(cb);
                    row.append(elText("span", "mod-sub-kind", this.t(it.kind === "patch" ? "mod_kind_patch" : it.kind === "engine" ? "mod_kind_engine" : "mod_kind_file")));
                    row.append(elText("span", "mod-sub-name", it.name));
                    if (it.category) row.append(elText("span", "mod-tag", it.category));
                    if (it.description) row.append(elText("span", "mod-sub-desc", it.description));
                    body.append(row);
                }

                el.append(body);
                return { el, sw: swInput };
            };

            // 1) Local /mods/*.mod files (anything not synced from the website) at the top.
            const localMods = mods.filter(m => m.error ? !/^MOD\d{4}\b/i.test(m.file) : !isSiteMod(m));
            const siteMods = mods.filter(m => m.error ? /^MOD\d{4}\b/i.test(m.file) : isSiteMod(m));
            localMods.sort((a, b) => (a.error ? 0 : 1) - (b.error ? 0 : 1) || (a.name || a.file).localeCompare(b.name || b.file));
            if (localMods.length) {
                list.insertBefore(elText("div", "mods-subhead", this.t("mods_group_local")), empty);
                for (const m of localMods) list.insertBefore(buildRow(m).el, empty);
            }

            // 2) Installed website mods grouped by catalog package, each collapsible
            //    with a master switch that turns every mod in the group on/off.
            if (siteMods.length) {
                const makeGroup = (key: "uotiara" | "uiscias", title: string): ModGroupState => {
                    const details = elText("details", "mod-group") as HTMLDetailsElement;
                    details.dataset.group = key;
                    const summary = elText("summary", "mod-group-header");
                    summary.append(elText("span", "mod-group-name", title));
                    const count = elText("span", "mod-item-count", "");
                    summary.append(count);
                    const swLabel = document.createElement("label");
                    swLabel.className = "switch switch-sm mod-group-switch";
                    swLabel.dataset.tooltip = "tooltip_mods_group_toggle";
                    swLabel.addEventListener("click", e => e.stopPropagation());
                    const swInput = document.createElement("input");
                    swInput.type = "checkbox";
                    const swSlider = document.createElement("span");
                    swSlider.className = "slider";
                    swLabel.append(swInput, swSlider);
                    summary.append(swLabel);
                    const body = elText("div", "mod-group-items") as HTMLDivElement;
                    const emptyEl = elText("div", "mods-group-empty", this.t("mods_group_empty")) as HTMLDivElement;
                    emptyEl.style.display = "none";
                    body.append(emptyEl);
                    details.append(summary, body);
                    const state: ModGroupState = { key, details, body, count, sw: swInput, empty: emptyEl, items: [], rows: new Map(), busy: false, refresh: () => {} };
                    state.refresh = () => {
                        const total = state.items.length;
                        const enabled = state.items.filter(m => m.enabled).length;
                        count.textContent = this.t("mods_item_count", [enabled < total ? enabled + "/" + total : String(total)]);
                        swInput.checked = total > 0 && enabled === total;
                        swInput.indeterminate = enabled > 0 && enabled < total;
                        swInput.disabled = total === 0 || state.busy;
                        emptyEl.style.display = total === 0 ? "" : "none";
                    };
                    swInput.addEventListener("change", () => {
                        if (state.busy) return;
                        const target = swInput.checked;
                        void (async () => {
                            state.busy = true;
                            swInput.disabled = true;
                            for (const r of state.rows.values()) r.sw.disabled = true;
                            try {
                                const files = state.items.map(m => m.file);
                                if (files.length) await invoke("set_mods_enabled", { files, enabled: target });
                                for (const m of state.items) {
                                    m.enabled = target;
                                    const r = state.rows.get(m.file);
                                    if (r) { r.el.classList.toggle("mod-disabled", !target); r.sw.checked = target; }
                                }
                                if (key === "uotiara") {
                                    const ids = state.items.map(m => siteIdOf(m)).filter((id): id is number => id !== null);
                                    const inst = this.uotiara?.install;
                                    if (this.config.uotiara_sync && inst && ids.length) {
                                        try {
                                            await invoke("set_uotiara_mods_installed", { ids, installed: target });
                                            for (const e of inst.mods) if (ids.includes(e.id)) e.installed = target;
                                            this.renderUotiaraStatus();
                                        } catch (e) {
                                            this.log(this.t("log_uotiara_write_failed", [String(e)]), "warn");
                                        }
                                    }
                                }
                                if (state.items.some(m => m.mod_type === "runtime" || m.mod_type === "hybrid")) {
                                    await invoke("sync_runtime_mod_patches", { modFilesEnabled: this.config.mod_install_mod_files !== false }).catch(() => {});
                                }
                                void this.updateLaunchAllVisibility();
                                this.scheduleApplyMods();
                            } catch (e) {
                                this.log(this.t("mods_toggle_failed", [title, String(e)]), "error");
                            } finally {
                                state.busy = false;
                                for (const r of state.rows.values()) r.sw.disabled = false;
                                state.refresh();
                            }
                        })();
                    });
                    return state;
                };
                const groups = new Map<string, ModGroupState>();
                for (const def of [{ key: "uotiara" as const, title: this.t("mods_group_uotiara") }, { key: "uiscias" as const, title: this.t("mods_group_uiscias") }]) {
                    const g = makeGroup(def.key, def.title);
                    groups.set(def.key, g);
                    list.insertBefore(g.details, empty);
                }
                siteMods.sort((a, b) => (siteIdOf(a) ?? 0) - (siteIdOf(b) ?? 0));
                for (const m of siteMods) {
                    const g = groups.get(packageOf(m)) ?? groups.get("uotiara")!;
                    if (m.error) {
                        const row = elText("div", "mod-item");
                        row.append(elText("span", "mod-item-name", m.file), elText("span", "mod-item-err", m.error));
                        g.body.insertBefore(row, g.empty);
                        continue;
                    }
                    const built = buildRow(m, () => g.refresh());
                    g.items.push(m);
                    g.rows.set(m.file, { el: built.el as HTMLDetailsElement, sw: built.sw! });
                    g.body.insertBefore(built.el, g.empty);
                }
                for (const g of groups.values()) g.refresh();
            }
        } catch (e) {
            this.log(this.t("log_mods_list_failed", [String(e)]), "error");
            if (empty) { empty.textContent = String(e); empty.style.display = ""; }
        }
        if (document.getElementById("mods")?.classList.contains("active")) this.logModParseErrors();
        void this.updateLaunchAllVisibility();
    }

    /** Catalog source: config override or the website's Mods page. http(s) only. */
    private modCatalogUrl(): string {
        const u = (this.config.mod_remote_url || "").trim().replace(/\/+$/, "");
        // The Mods page URL (the old default) now means the site's JSON catalog.
        if (!/^https?:\/\//i.test(u) || u === DEFAULT_MOD_CATALOG_URL) return SITE_MOD_CATALOG_API;
        return u;
    }

    /** The website builds packages at `<origin>/api/pack` (POST {selected, format}). */
    private modPackUrl(): string {
        try { return new URL(this.modCatalogUrl()).origin + "/api/pack"; }
        catch { return new URL(DEFAULT_MOD_CATALOG_URL).origin + "/api/pack"; }
    }

    private async refreshRemoteMods(force = false) {
        const list  = document.getElementById("mods-list");
        const empty = document.getElementById("mods-empty");
        const path  = document.getElementById("mods-path");
        if (!list) return;
        const url = this.modCatalogUrl();
        if (path) path.textContent = url;
        list.querySelectorAll(".mod-item, .mod-group, .mods-subhead").forEach(el => el.remove());
        if (!this.webModCatalog || force) {
            if (empty) { empty.textContent = this.t("mods_loading"); empty.style.display = ""; }
            try {
                await this.loadWebModCatalog();
                this.populateModCategories();
            } catch (e) {
                this.log(this.t("mods_catalog_failed", [String(e)]), "warn");
                if (this.modBrowserMode === 'remote' && empty) {
                    empty.textContent = this.t("mods_catalog_failed", [String(e)]);
                    empty.style.display = "";
                }
                return;
            }
        }
        await this.refreshInstalledWebMods();
        await this.refreshSiteAccount();
        if (this.modBrowserMode === 'remote') this.renderRemoteMods();
        await this.syncFromUotiara();
    }

    // ── Website account (Mods tab) ──────────────────────────────────────────

    /** Read the website session (shared with the Browser tab) and the account's picks. */
    private async refreshSiteAccount() {
        if (!isTauri()) return;
        try {
            const me = await invoke("site_account") as SiteAccount | null;
            const was = this.siteAccount?.username;
            this.siteAccount = me && typeof me.username === "string" ? me : null;
            if (this.siteAccount) {
                const res = await invoke("site_get_selections") as { selections?: Record<string, string>; updatedAt?: string | null };
                this.siteSelections = { ...(res.selections ?? {}) };
                // First sign-in from this PC: the account has never saved picks, so
                // start them from the website mods installed here.
                if (!res.updatedAt && this.webModRevisions.size > 0) {
                    for (const [id, rev] of this.webModRevisions) {
                        const m = this.webModCatalog?.find(w => w.id === id);
                        const pick = rev && m?.versions?.some(v => v.id === rev) ? rev : m?.revision;
                        if (pick) this.siteSelections[String(id)] = pick;
                    }
                    await this.saveSiteSelections();
                }
                if (was !== this.siteAccount.username) this.log(this.t("log_site_signed_in", [this.siteAccount.username]), "info");
            } else {
                this.siteSelections = {};
            }
        } catch (e) {
            this.log(this.t("log_site_account_failed", [String(e)]), "warn");
        }
        this.renderSiteAccount();
    }

    private async saveSiteSelections() {
        if (!this.siteAccount) return;
        try {
            const res = await invoke("site_put_selections", { selections: this.siteSelections }) as { selections?: Record<string, string> };
            if (res?.selections) this.siteSelections = { ...res.selections };
        } catch (e) {
            this.log(this.t("log_site_selections_failed", [String(e)]), "warn");
        }
        this.renderSiteAccount();
    }

    /** Show the sign-in form or the signed-in row (Online view only). */
    private renderSiteAccount() {
        const box = document.getElementById("mods-account");
        if (!box) return;
        box.style.display = this.modBrowserMode === 'remote' && isTauri() ? "" : "none";
        const out = document.getElementById("mods-account-out");
        const inn = document.getElementById("mods-account-in");
        if (out) out.style.display = this.siteAccount ? "none" : "";
        if (inn) inn.style.display = this.siteAccount ? "" : "none";
        const name = document.getElementById("mods-account-name");
        if (name && this.siteAccount) name.textContent = this.t("mods_account_signed_in", [this.siteAccount.displayName || this.siteAccount.username]);
        const sel = document.getElementById("mods-account-sel");
        if (sel) sel.textContent = this.t("mods_account_selected", [String(Object.keys(this.siteSelections).length)]);
        const btn = document.getElementById("btn-mods-account-sync") as HTMLButtonElement | null;
        if (btn) btn.disabled = this.siteSyncing;
    }

    private setupSiteAccount() {
        const login = async () => {
            const user = document.getElementById("mods-account-user") as HTMLInputElement | null;
            const pass = document.getElementById("mods-account-pass") as HTMLInputElement | null;
            const btn = document.getElementById("btn-mods-account-login") as HTMLButtonElement | null;
            if (!user || !pass || !user.value.trim() || !pass.value) return;
            if (btn) btn.disabled = true;
            try {
                await invoke("site_login", { username: user.value.trim(), password: pass.value });
                pass.value = "";
                await this.refreshSiteAccount();
                if (this.modBrowserMode === 'remote') this.renderRemoteMods();
                await this.syncFromUotiara();
            } catch (e) {
                this.log(this.t("log_site_login_failed", [String(e)]), "error");
            } finally {
                if (btn) btn.disabled = false;
            }
        };
        document.getElementById("btn-mods-account-login")?.addEventListener("click", login);
        document.getElementById("mods-account-pass")?.addEventListener("keydown", e => { if ((e as KeyboardEvent).key === "Enter") login(); });
        document.getElementById("btn-mods-account-web")?.addEventListener("click", () => {
            this.openInBrowserTab(`${SITE_HOME}login?returnTo=${encodeURIComponent("/mabipatcher/mods")}`);
        });
        document.getElementById("btn-mods-account-logout")?.addEventListener("click", async () => {
            try { await invoke("site_logout"); } catch (e) { this.log(String(e), "warn"); }
            this.siteAccount = null;
            this.siteSelections = {};
            this.log(this.t("log_site_signed_out"), "info");
            this.renderSiteAccount();
            if (this.modBrowserMode === 'remote') this.renderRemoteMods();
        });
        document.getElementById("btn-mods-account-sync")?.addEventListener("click", async () => {
            await this.syncSiteSelections();
            if (this.modBrowserMode === 'remote') this.renderRemoteMods();
        });
    }

    /** Install every account pick that is missing here or on another revision,
     *  and tick it in the uotiara installer. */
    private async syncSiteSelections(deferApply = false): Promise<number> {
        if (!this.siteAccount || this.siteSyncing) return 0;
        this.siteSyncing = true;
        this.renderSiteAccount();
        window.clearTimeout(this.applyModsTimer);
        this.applyModsTimer = undefined;
        let done = 0;
        try {
            if (!this.webModCatalog) await this.loadWebModCatalog();
            await this.refreshInstalledWebMods();
            const byId = new Map((this.webModCatalog ?? []).map(m => [m.id, m]));
            const todo = Object.entries(this.siteSelections).flatMap(([id, rev]) => {
                const m = byId.get(Number(id));
                if (!m || !m.versions?.some(v => v.id === rev)) return [];
                return this.webModsInstalled.has(m.id) && this.webModRevisions.get(m.id) === rev ? [] : [{ m, rev }];
            });
            const format = (document.getElementById("mods-format") as HTMLSelectElement | null)?.value === "pack" ? "pack" : "it";
            const installedIds: number[] = [];
            await this.runModSyncPool("Account Sync", todo, ({ m }) => m.name, async ({ m, rev }) => {
                try {
                    await this.installWebMod(m, format, rev, false, false, false);
                    installedIds.push(m.id);
                    done++;
                } catch (e) {
                    this.log(this.t("log_mods_install_failed", [String(e)]), "error");
                }
            });
            if (installedIds.length > 0 && this.config.uotiara_sync && this.uotiara?.install) {
                try { await invoke("set_uotiara_mods_installed", { ids: installedIds, installed: true }); }
                catch (e) { this.log(this.t("log_uotiara_write_failed", [String(e)]), "warn"); }
            }
            if (!deferApply && done > 0) this.scheduleApplyMods();
            this.log(this.t("log_site_sync_done", [String(done), String(todo.length)]), done === todo.length ? "info" : "warn");
        } catch (e) {
            this.log(this.t("log_site_selections_failed", [String(e)]), "warn");
        } finally {
            this.siteSyncing = false;
            this.renderUotiaraStatus();
            this.renderSiteAccount();
        }
        return done;
    }

    /** Build one website mod at `revision` (null = latest) into mods/web/, record
     *  it, tick it in uotiara and, when `select`, save it as an account pick. */
    private async installWebMod(m: WebMod, format: string, revision: string | null, select = true, apply = true, mirror = true): Promise<string> {
        const rev = revision ?? m.revision ?? null;
        const v = m.versions?.find(x => x.id === rev);
        // Without a website account the exe builds the revision from GitHub.
        const source = v?.commit && !v.hasDelete ? { commit: v.commit, files: v.fileList ?? [] } : null;
        const saved = await invoke("install_web_mod", {
            packUrl: this.modPackUrl(), id: m.id, name: m.name, format, version: rev, revision: rev, source,
        }) as string;
        this.webModsInstalled.add(m.id);
        this.webModRevisions.set(m.id, rev);
        this.log(this.t("log_mods_web_installed", [m.name, saved]), "info");
        if (apply) this.scheduleApplyMods();
        if (mirror) await this.mirrorToUotiara(m.id, true);
        if (select && this.siteAccount && rev && this.siteSelections[String(m.id)] !== rev) {
            this.siteSelections[String(m.id)] = rev;
            await this.saveSiteSelections();
        }
        return saved;
    }

    /**
     * Read the uotiara installer's registry record and install every website
     * mod it has ticked that `mods/web/` lacks. The reverse direction (untick
     * in uotiara when a mod is removed here) runs from the row buttons.
     */
    private async syncFromUotiara() {
        if (this.uotiaraSyncing) return;
        try { this.uotiara = await invoke("read_uotiara_install") as UotiaraInfo; }
        catch (e) { this.uotiara = null; this.log(this.t("log_uotiara_read_failed", [String(e)]), "warn"); }
        this.renderUotiaraStatus();
        const inst = this.uotiara?.install;
        if (!this.config.uotiara_sync || !inst || !this.webModCatalog) return;
        const byId = new Map(this.webModCatalog.map(m => [m.id, m]));
        // Archived mods (no catalog revision) cannot be installed; skip them.
        const missing = inst.mods.filter(m => m.installed && !!byId.get(m.id)?.revision && !this.webModsInstalled.has(m.id));
        if (missing.length === 0) return;
        this.uotiaraSyncing = true;
        window.clearTimeout(this.applyModsTimer);
        this.applyModsTimer = undefined;
        const format = (document.getElementById("mods-format") as HTMLSelectElement | null)?.value === "pack" ? "pack" : "it";
        let done = 0, failed = 0, lastError = "";
        let abortBatch = false;
        try {
            await this.runModSyncPool(
                "UOTiara Sync",
                missing,
                (m) => byId.get(m.id)!.name,
                async (m) => {
                    const w = byId.get(m.id)!;
                    try {
                        // An account pick keeps its revision; otherwise the latest. The
                        // account picks are saved once after the loop, not per mod.
                        let rev = this.siteSelections[String(w.id)] ?? w.revision ?? null;
                        try { await this.installWebMod(w, format, rev, false, false, false); }
                        catch (e) {
                            const text = String(e);
                            if (/HTTP 4\d\d/.test(text)) {
                                // A saved pick the site no longer offers: use the latest.
                                if (!text.includes("available version") || !w.revision || rev === w.revision) throw e;
                                rev = w.revision;
                            } else {
                                // One retry after a pause: long batches hit server timeouts.
                                await new Promise(r => setTimeout(r, 3000));
                            }
                            await this.installWebMod(w, format, rev, false, false, false);
                        }
                        if (this.siteAccount && rev) this.siteSelections[String(w.id)] = rev;
                        done++;
                    } catch (e) {
                        failed++;
                        lastError = String(e);
                        this.log(this.t("log_uotiara_mod_failed", [w.name, lastError]), "warn");
                        // The site refusing every package (login required, offline): stop.
                        if (done === 0 && failed >= 3) abortBatch = true;
                    }
                },
                () => abortBatch,
            );
        } finally {
            this.uotiaraSyncing = false;
        }
        if (done > 0) {
            this.scheduleApplyMods();
            await this.saveSiteSelections();
        }
        this.log(this.t("log_uotiara_synced", [String(done), String(missing.length)]), failed ? "warn" : "info");
        this.renderUotiaraStatus();
        if (this.modBrowserMode === 'remote') this.renderRemoteMods();
    }

    /** One status line under the catalog URL: installed uotiara version, latest, mods ticked. */
    private renderUotiaraStatus(progress?: string, doneCount?: number, totalCount?: number) {
        const chk = document.getElementById("mods-uotiara-sync") as HTMLInputElement | null;
        if (chk) chk.checked = this.config.uotiara_sync !== false;
        const el = document.getElementById("mods-uotiara-status");
        if (!el) return;
        const info = this.uotiara;
        const inst = info?.install;
        if (!inst && !progress) {
            el.textContent = info ? this.t("mods_uotiara_none") : "";
            return;
        }
        const parts: string[] = [];
        if (inst) {
            const ticked = inst.mods.filter(m => m.installed).length;
            parts.push(this.t("mods_uotiara_installed", [inst.version, String(ticked), String(inst.mods.length)]));
            if (info?.latest) {
                parts.push(info.latest === inst.version
                    ? this.t("mods_uotiara_latest", [info.latest])
                    : this.t("mods_uotiara_update", [info.latest]));
            }
        }
        if (progress) parts.push(progress);
        el.textContent = parts.join(" · ");
        if (typeof doneCount === "number" && typeof totalCount === "number" && totalCount > 0) {
            const bar = document.createElement("progress");
            bar.max = totalCount;
            bar.value = Math.min(doneCount, totalCount);
            bar.style.width = "100%";
            bar.style.height = "8px";
            bar.style.marginTop = "4px";
            bar.style.display = "block";
            el.appendChild(bar);
        }
    }

    /** Mirror an install/remove done here into the uotiara installer's checkboxes. */
    private async mirrorToUotiara(id: number, installed: boolean) {
        const inst = this.uotiara?.install;
        if (!this.config.uotiara_sync || !inst) return;
        const entry = inst.mods.find(m => m.id === id);
        if (!entry || entry.installed === installed) return;
        try {
            await invoke("set_uotiara_mods_installed", { ids: [id], installed });
            entry.installed = installed;
            this.renderUotiaraStatus();
        } catch (e) {
            this.log(this.t("log_uotiara_write_failed", [String(e)]), "warn");
        }
    }

    /** Fetch the website catalog into webModCatalog (in Rust, so CORS doesn't apply;
     *  the site has no JSON list, so the command reads the Mods page's JS bundle). */
    private async loadWebModCatalog(): Promise<WebMod[]> {
        const raw = await invoke("fetch_web_mods_catalog", { url: this.modCatalogUrl() }) as unknown;
        const arr: unknown[] = Array.isArray(raw) ? raw
            : (raw && Array.isArray((raw as any).mods)) ? (raw as any).mods : [];
        this.webModCatalog = arr.filter((m): m is WebMod =>
            !!m && typeof (m as any).id === "number" && typeof (m as any).name === "string")
            .map(m => this.normalizeWebMod(m));
        return this.webModCatalog;
    }

    /** `/api/mods/catalog` entries carry `latest` + `versions[]` (each with its files);
     *  older catalogs carry `version` / `files` / `hasDelete` directly. */
    private normalizeWebMod(raw: WebMod): WebMod {
        const r = raw as WebMod & { latest?: string | null; versions?: unknown };
        if (!Array.isArray(r.versions)) return raw;
        const versions = (r.versions as any[])
            .filter(v => v && typeof v.id === "string")
            .map(v => {
                const files = Array.isArray(v.files) ? v.files : [];
                return { id: v.id as string, version: String(v.version ?? v.id),
                    files: files.length, hasDelete: files.some((f: any) => f?.action === "delete"),
                    commit: typeof v.commit === "string" ? v.commit : null,
                    fileList: files.filter((f: any) => f && typeof f.path === "string").map((f: any) => ({
                        path: String(f.path), action: String(f.action ?? "replace"), sha256: String(f.sha256 ?? "") })) };
            });
        const latest = versions.find(v => v.id === r.latest) ?? null;
        return {
            ...raw, versions, revision: latest?.id ?? null,
            version: latest?.version ?? versions[0]?.version,
            files: latest?.files ?? versions[0]?.files,
            hasDelete: (latest ?? versions[0])?.hasDelete ?? false,
        };
    }

    private async refreshInstalledWebMods() {
        try { this.webModsInstalled = new Set(await invoke("list_installed_web_mods") as number[]); }
        catch { /* keep previous set */ }
        try {
            const info = await invoke("installed_web_mods_info") as { id: number; version: string | null }[];
            this.webModRevisions = new Map(info.map(i => [i.id, i.version ?? null]));
        } catch { /* keep previous map */ }
    }

    private populateModCategories() {
        const sel = document.getElementById("mods-category") as HTMLSelectElement | null;
        if (!sel || !this.webModCatalog) return;
        const current = sel.value;
        while (sel.options.length > 1) sel.remove(1);
        const cats = [...new Set(this.webModCatalog.map(m => m.category).filter(Boolean) as string[])].sort();
        for (const c of cats) {
            const o = document.createElement("option");
            o.value = c;
            o.textContent = c;
            sel.append(o);
        }
        sel.value = cats.includes(current) ? current : "";
    }

    /** Render the website catalog with the current search / category / installed filters. */
    private renderRemoteMods() {
        const list  = document.getElementById("mods-list");
        const empty = document.getElementById("mods-empty");
        if (!list || !this.webModCatalog) return;
        const q   = ((document.getElementById("mods-search") as HTMLInputElement | null)?.value || "").trim().toLowerCase();
        const cat = (document.getElementById("mods-category") as HTMLSelectElement | null)?.value || "";
        const installedOnly = (document.getElementById("mods-installed-only") as HTMLInputElement | null)?.checked ?? false;
        const shown = this.webModCatalog.filter(m =>
            // Archived mods (no current revision) only while installed or picked.
            (m.revision !== null || this.webModsInstalled.has(m.id) || !!this.siteSelections[String(m.id)]) &&
            (!cat || m.category === cat) &&
            (!installedOnly || this.webModsInstalled.has(m.id)) &&
            (!q || [m.name, m.description, m.author, m.category, ...(m.tags ?? [])]
                .some(s => (s || "").toLowerCase().includes(q))));

        const scroll = list.scrollTop;
        list.querySelectorAll(".mod-item, .mod-group, .mods-subhead").forEach(el => el.remove());
        const count = document.getElementById("mods-count");
        if (count) count.textContent = this.t("mods_count", [
            String(shown.length), String(this.webModCatalog.length), String(this.webModsInstalled.size)]);
        if (empty) {
            empty.textContent = this.webModCatalog.length === 0 ? this.t("mod_no_remote") : this.t("mods_no_match");
            empty.style.display = shown.length === 0 ? "" : "none";
        }
        // Website data is remote: build rows with textContent only.
        for (const m of shown) list.insertBefore(this.buildWebModRow(m), empty);
        list.scrollTop = scroll;
    }

    private buildWebModRow(m: WebMod): HTMLElement {
        const installed = this.webModsInstalled.has(m.id);
        const el = elText("div", installed ? "mod-item installed" : "mod-item");
        const header = elText("div", "mod-item-header");
        header.append(elText("span", "mod-item-name", m.name));
        header.append(elText("span", "mod-item-id", `MOD${String(m.id).padStart(4, "0")}`));
        if (installed) header.append(elText("span", "mod-item-badge-installed", this.t("mod_install_ok")));
        if (m.hasDelete) header.append(elText("span", "mod-item-badge-delete", this.t("mods_deletes_badge")));

        const actions = elText("span", "mod-item-actions");
        // Version picker: the account pick, else the installed revision, else the latest.
        let versionSel: HTMLSelectElement | null = null;
        if (m.versions && m.versions.length > 0) {
            versionSel = elText("select", "form-input mod-item-version");
            versionSel.dataset.tooltip = "mods_version_tooltip";
            for (const v of m.versions) {
                const o = elText("option", "", v.id === m.revision ? this.t("mods_version_latest", [v.version]) : v.version);
                o.value = v.id;
                versionSel.append(o);
            }
            const want = this.siteSelections[String(m.id)] ?? this.webModRevisions.get(m.id) ?? m.revision;
            if (want && m.versions.some(v => v.id === want)) versionSel.value = want;
            versionSel.addEventListener("change", async () => {
                // A picked mod keeps the new version on the account; install applies it here.
                if (this.siteAccount && this.siteSelections[String(m.id)]) {
                    this.siteSelections[String(m.id)] = versionSel!.value;
                    await this.saveSiteSelections();
                }
            });
            actions.append(versionSel);
        }
        const installBtn = elText("button", "tab-btn", this.t(installed ? "mods_reinstall" : "mod_install"));
        installBtn.addEventListener("click", async () => {
            const format = (document.getElementById("mods-format") as HTMLSelectElement | null)?.value === "pack" ? "pack" : "it";
            // Signed out, only revisions with a GitHub source can be built here.
            const pick = m.versions?.find(v => v.id === (versionSel?.value || m.revision));
            if (isTauri() && !this.siteAccount && pick && (!pick.commit || pick.hasDelete)) {
                this.log(this.t("mods_signin_required"), "warn");
                document.getElementById("mods-account-user")?.focus();
                return;
            }
            installBtn.disabled = true;
            installBtn.textContent = this.t("mod_installing");
            try {
                await this.installWebMod(m, format, versionSel?.value || null);
                this.renderRemoteMods();
            } catch (e) {
                installBtn.disabled = false;
                installBtn.textContent = this.t(installed ? "mods_reinstall" : "mod_install");
                this.log(this.t("log_mods_install_failed", [String(e)]), "error");
            }
        });
        actions.append(installBtn);
        if (installed) {
            const removeBtn = elText("button", "tab-btn", this.t("mods_remove"));
            removeBtn.addEventListener("click", async () => {
                removeBtn.disabled = true;
                try {
                    await invoke("remove_web_mod", { id: m.id });
                    this.webModsInstalled.delete(m.id);
                    this.webModRevisions.delete(m.id);
                    this.log(this.t("log_mods_web_removed", [m.name]), "info");
                    this.scheduleApplyMods();
                    await this.mirrorToUotiara(m.id, false);
                    if (this.siteAccount && this.siteSelections[String(m.id)]) {
                        delete this.siteSelections[String(m.id)];
                        await this.saveSiteSelections();
                    }
                    this.renderRemoteMods();
                } catch (e) {
                    removeBtn.disabled = false;
                    this.log(this.t("log_mods_install_failed", [String(e)]), "error");
                }
            });
            actions.append(removeBtn);
        }
        header.append(actions);

        const byline: string[] = [];
        if (m.version) byline.push(`v${m.version}`);
        if (m.author) byline.push(m.author);
        if (typeof m.files === "number") byline.push(this.t("mod_file_count", [String(m.files)]));
        const meta = elText("div", "mod-item-meta", byline.join(" · "));
        if (m.category) meta.append(elText("span", "mod-tag", m.category));
        for (const tag of m.tags ?? []) meta.append(elText("span", "mod-tag", tag));
        el.append(header, meta);
        // The site's descriptions often just repeat the name; skip those.
        if (m.description && m.description !== m.name) el.append(elText("div", "mod-item-desc", m.description));
        return el;
    }

    private async applyModFromDashboard(modFilePath: string, modType?: string) {
        try {
            const toml = await invoke("load_mod_file", { path: modFilePath }) as string;
            const modDir = modFilePath.replace(/[\\/][^\\/]+$/, "");
            // Runtime/AOB mods have no archive: arm the patches, no file dialog.
            if (modType === "runtime") {
                const result = await invoke("apply_mod", { modToml: toml, archive: null, key: null, modDir }) as any;
                alert(this.t("mod_armed_summary", [String(result.name), String(result.enabled_count), String(result.patches_count)]));
                return;
            }
            const { open } = await import("./platform/dialog");
            const archivePath = await open({
                title: this.t("dlg_select_target_archive"),
                filters: [{ name: this.t("dlg_filter_archive"), extensions: ["it", "pack"] }],
            });
            if (!archivePath) return;
            const archStr = typeof archivePath === "string" ? archivePath : (archivePath as any).path ?? (archivePath as any[])[0];
            const result = await invoke("apply_mod", {
                modToml: toml,
                archive: archStr,
                key: null,
                modDir,
            }) as any;
            alert(this.t("mod_applied_summary", [String(result.name), String(result.replaced), String(result.deleted), String(result.patched)]));
        } catch (err) { alert(this.t("mod_apply_failed", [String(err)])); }
    }

    /** The self-update check already ran before the window showed. */
    private selfUpdateChecked = false;
    private applyModsTimer: number | undefined;
    private applyModsRunning = 0;
    private applyModsLast: Promise<void> = Promise.resolve();
    /** The startup mods check: loose uotiara files packed, game archive current or not. */
    private modsPrepared: Promise<ModsPrepareReport | null> = Promise.resolve(null);
    /** The Mods tab's first community sync; it can download mods at startup. */
    private communityFirstSync: Promise<void> = Promise.resolve();
    /** .mod row errors already written to the Logs console this session. */
    private modParseWarned = new Set<string>();

    /** Rebuild the game's uotiara_00001.it 3 s after the last mod change, so a
     *  sync of many mods builds it once. */
    private scheduleApplyMods() {
        window.clearTimeout(this.applyModsTimer);
        this.applyModsTimer = window.setTimeout(() => {
            this.applyModsTimer = undefined;
            void this.applyModsToGame();
        }, 3000);
    }

    /** Runs a pending rebuild now and waits for the last one to finish. */
    private async flushApplyMods() {
        if (this.applyModsTimer !== undefined) {
            window.clearTimeout(this.applyModsTimer);
            this.applyModsTimer = undefined;
            await this.applyModsToGame();
            return;
        }
        await this.applyModsLast;
    }

    /** Merge the uotiara files and every installed mod into the game's package folder. */
    private applyModsToGame(): Promise<void> {
        // Runs queue behind each other: two at once would both write uotiara_00001.it.
        this.applyModsLast = this.applyModsLast.then(() => this.applyModsRun());
        return this.applyModsLast;
    }

    /** Resolve the target game folder from the selected launcher profile, falling back to patcher_game_path. */
    private activeModsGamePath(): { path: string; profileName: string | null } {
        const profile = this.launcherProfiles.find(p => p.id === this.activeProfileId);
        const profileDir = typeof profile?.client_dir === "string" ? profile.client_dir.trim() : "";
        if (profileDir) {
            return { path: profileDir, profileName: profile?.name || null };
        }
        return { path: (this.config.patcher_game_path || "").trim(), profileName: null };
    }

    private updateModsProfileTarget() {
        const el = document.getElementById("mods-profile-target");
        if (!el) return;
        const { path, profileName } = this.activeModsGamePath();
        if (!path) {
            el.textContent = this.t("mods_profile_target_none");
            el.title = "";
            return;
        }
        el.textContent = profileName ? this.t("mods_profile_target", [profileName, path]) : path;
        el.title = path;
    }

    private modInstallMethods() {
        return {
            data_folder: !!this.config.mod_install_data,
            it_package: this.config.mod_install_it !== false,
            pack_package: !!this.config.mod_install_pack,
            mod_files: this.config.mod_install_mod_files !== false,
        };
    }

    private async applyModsRun() {
        const { path: gp } = this.activeModsGamePath();
        if (!gp) { this.log(this.t("log_mods_apply_no_game"), "warn"); return; }
        const btn = document.getElementById("btn-apply-mods-game") as HTMLButtonElement | null;
        // A click and the timer can overlap; the button comes back after the last run.
        this.applyModsRunning++;
        if (btn) btn.disabled = true;
        this.log(this.t("log_mods_applying"), "info");
        try {
            const methods = this.modInstallMethods();
            const r = await invoke<{ archive: string; mods: number; files: number; skipped: string[] }>("apply_mods_to_game", { gamePath: gp, methods });
            for (const s of r.skipped) this.log(this.t("log_mods_apply_skipped", [s]), "warn");
            if (!r.archive && r.mods === 0 && r.files === 0) {
                this.log(this.t("log_mods_apply_none_selected"), "info");
            } else {
                this.log(this.t("log_mods_applied", [String(r.mods), String(r.files), r.archive]), "success");
            }
        } catch (e) {
            this.log(this.t("log_mods_apply_failed", [String(e)]), "error");
        } finally {
            if (--this.applyModsRunning === 0 && btn) btn.disabled = false;
        }
    }

    private setupModsActions() {
        this.communityFirstSync = setupCommunityMods(
            (key, args) => this.t(key, args),
            (message, level) => this.log(message, level),
            url => this.openInBrowserTab(url),
            () => {
                this.scheduleApplyMods();
                if (this.modBrowserMode === 'local') void this.refreshModsList();
            }
        );

        const dataEl = document.getElementById("mod-method-data") as HTMLInputElement | null;
        const itEl = document.getElementById("mod-method-it") as HTMLInputElement | null;
        const packEl = document.getElementById("mod-method-pack") as HTMLInputElement | null;
        const modFilesEl = document.getElementById("mod-method-mod-files") as HTMLInputElement | null;
        const fmtSel = document.getElementById("mods-format") as HTMLSelectElement | null;

        if (dataEl) dataEl.checked = !!this.config.mod_install_data;
        if (itEl) itEl.checked = this.config.mod_install_it !== false;
        if (packEl) packEl.checked = !!this.config.mod_install_pack;
        if (modFilesEl) modFilesEl.checked = this.config.mod_install_mod_files !== false;

        const syncFormatDropdown = () => {
            if (!fmtSel) return;
            const itOn = this.config.mod_install_it !== false;
            const packOn = !!this.config.mod_install_pack;
            if (packOn && !itOn) fmtSel.value = "pack";
            else if (itOn && !packOn) fmtSel.value = "it";
        };
        syncFormatDropdown();

        const onArchiveMethodChange = () => {
            if (dataEl) this.config.mod_install_data = dataEl.checked;
            if (itEl) this.config.mod_install_it = itEl.checked;
            if (packEl) this.config.mod_install_pack = packEl.checked;
            this.saveConfig();
            syncFormatDropdown();
            this.scheduleApplyMods();
        };
        dataEl?.addEventListener("change", onArchiveMethodChange);
        itEl?.addEventListener("change", onArchiveMethodChange);
        packEl?.addEventListener("change", onArchiveMethodChange);

        modFilesEl?.addEventListener("change", () => {
            const enabled = modFilesEl.checked;
            this.config.mod_install_mod_files = enabled;
            this.saveConfig();
            if (this.modBrowserMode === "local") {
                document.getElementById("mods-list")?.classList.toggle("mods-files-disabled", !enabled);
            }
            if (isTauri()) {
                invoke("sync_runtime_mod_patches", { modFilesEnabled: enabled })
                    .catch(e => this.log(String(e), "warn"));
            }
        });

        const nps64Pill = document.getElementById("mod-method-nps64-pill");
        const nps64El = document.getElementById("mod-method-nps64") as HTMLInputElement | null;
        const nps64Label = document.getElementById("mod-method-nps64-label");
        const dataPill = document.getElementById("mod-method-data-pill");
        const modFilesPill = document.getElementById("mod-method-mod-files-pill");

        const applyModCapabilities = (caps: {
            nps64_present: boolean;
            nps64_dat_present: boolean;
            nps64_active: boolean;
            nps64_version: string | null;
            has_mod_files: boolean;
            data_folder_mod_enabled: boolean;
        }) => {
            if (dataPill) {
                dataPill.style.display = (caps.data_folder_mod_enabled || !!this.config.mod_install_data) ? "" : "none";
            }
            if (modFilesPill) {
                modFilesPill.style.display = caps.has_mod_files ? "" : "none";
            }
            if (nps64Pill) {
                const showNps64 = caps.nps64_present && caps.nps64_dat_present;
                nps64Pill.style.display = showNps64 ? "" : "none";
                if (nps64El) nps64El.checked = caps.nps64_active;
                if (nps64Label) {
                    nps64Label.textContent = caps.nps64_version ? `nps64.dll v${caps.nps64_version}` : "nps64.dll";
                }
            }
        };

        if (isTauri()) {
            invoke("detect_mod_capabilities")
                .then((caps: any) => applyModCapabilities(caps))
                .catch(e => this.log(`detect_mod_capabilities: ${String(e)}`, "warn"));
        }

        nps64El?.addEventListener("change", () => {
            if (!isTauri()) return;
            const enable = nps64El.checked;
            invoke("toggle_nps64_proxy", { enable })
                .then((caps: any) => {
                    applyModCapabilities(caps);
                    this.log(`nps64.dll proxy ${enable ? "enabled" : "disabled"}${caps?.nps64_version ? ` (v${caps.nps64_version})` : ""}`, "info");
                })
                .catch(e => {
                    nps64El.checked = !enable;
                    this.log(`toggle_nps64_proxy failed: ${String(e)}`, "error");
                });
        });

        this.updateModsProfileTarget();
        document.getElementById("btn-apply-mods-game")?.addEventListener("click", () => void this.applyModsToGame());
        document.getElementById("btn-open-mods-dir")?.addEventListener("click", async () => {
            try {
                const dir = await invoke("get_mods_dir") as string;
                await invoke("open_folder", { path: dir });
                this.log(this.t("log_mods_opened_dir", [dir]), "info");
            } catch (e) { this.log(this.t("log_mods_open_dir_failed", [String(e)]), "error"); }
        });
        document.getElementById("btn-new-mod-template")?.addEventListener("click", async () => {
            try {
                const tmpl = await invoke("get_mod_template") as string;
                const dir  = await invoke("get_mods_dir") as string;
                const dest = dir + "\\new_mod.mod";
                await writeTextFile(dest, tmpl);
                await invoke("execute_terminal_command", { command: `explorer /select,"${dest}"` });
                this.log(this.t("log_mods_template_created", [dest]), "info");
            } catch (e) { this.log(this.t("log_mods_template_failed", [String(e)]), "error"); }
        });

        // Local / Online (website) view toggle
        const setView = (mode: 'local' | 'remote') => {
            if (this.modBrowserMode === mode) return;
            this.modBrowserMode = mode;
            this.refreshModsList();
        };
        document.getElementById("btn-mods-view-local")?.addEventListener("click", () => setView('local'));
        document.getElementById("btn-mods-view-online")?.addEventListener("click", () => setView('remote'));
        document.getElementById("btn-mods-refresh")?.addEventListener("click", () => {
            if (this.modBrowserMode === 'remote') this.refreshRemoteMods(true);
            else this.refreshModsList();
        });
        document.getElementById("mods-search")?.addEventListener("input", () => this.renderRemoteMods());
        document.getElementById("mods-category")?.addEventListener("change", () => this.renderRemoteMods());
        document.getElementById("mods-installed-only")?.addEventListener("change", () => this.renderRemoteMods());
        const uoSync = document.getElementById("mods-uotiara-sync") as HTMLInputElement | null;
        if (uoSync) {
            uoSync.checked = this.config.uotiara_sync !== false;
            uoSync.addEventListener("change", () => {
                this.config.uotiara_sync = uoSync.checked;
                this.saveConfig();
                if (uoSync.checked && this.modBrowserMode === 'remote') this.syncFromUotiara();
            });
        }
    }

    // ── VFS editing ─────────────────────────────────────────────────────────────

    private vfsPending: Array<{op: string; [k: string]: any}> = [];

    // Tree selection (keys "f:<entry name>" for files, "d:<folder path>" for folders)
    private vfsSel = new Set<string>();
    private vfsSelAnchor: string | null = null;
    // Pointer-based row drag (HTML5 DnD is swallowed by Tauri's native drop handler)
    private vfsDrag: {
        key: string; x: number; y: number; pointerId: number; active: boolean;
        ghost: HTMLElement | null; target: { folder: string; row: HTMLElement | null } | null;
    } | null = null;
    private vfsSuppressClick = false;

    private setupVfsEditing() {
        const tree = document.getElementById("file-tree")!;
        const toolbar = document.getElementById("vfs-toolbar")!;

        // Files dragged in from Explorer arrive as tauri://drag-* events (with paths and a
        // physical-pixel position), not as HTML5 drop events: highlight the hovered folder.
        listen("tauri://drag-enter", (event) => this.vfsExternalHover((event.payload as any)?.position));
        listen("tauri://drag-over", (event) => this.vfsExternalHover((event.payload as any)?.position));
        listen("tauri://drag-leave", () => this.vfsExternalHover(null));

        // Selection: click = single, Ctrl+click = toggle, Shift+click = range
        tree.addEventListener("click", (e) => {
            if (this.vfsSuppressClick) { e.stopPropagation(); e.preventDefault(); return; }
            const t = e.target as HTMLElement;
            if (t.closest("input")) return;
            const row = t.closest<HTMLElement>(".tree-row.folder, .tree-item");
            const key = row ? this.vfsRowKey(row) : null;
            if (!key) return;
            if (e.ctrlKey || e.metaKey) {
                if (this.vfsSel.has(key)) this.vfsSel.delete(key); else this.vfsSel.add(key);
                this.vfsSelAnchor = key;
                this.vfsPaintSelection();
                e.stopPropagation(); e.preventDefault();
                return;
            }
            if (e.shiftKey && this.vfsSelAnchor) {
                const rows = this.vfsVisibleRows();
                const keys = rows.map(r => this.vfsRowKey(r));
                const a = keys.indexOf(this.vfsSelAnchor), b = keys.indexOf(key);
                if (a >= 0 && b >= 0) {
                    this.vfsSel = new Set(keys.slice(Math.min(a, b), Math.max(a, b) + 1).filter((k): k is string => !!k));
                    this.vfsPaintSelection();
                    e.stopPropagation(); e.preventDefault();
                    return;
                }
            }
            this.vfsSel = new Set([key]);
            this.vfsSelAnchor = key;
            this.vfsPaintSelection();
        }, true);

        // Row dragging: move inside the tree, or drag out of the window to extract
        tree.addEventListener("pointerdown", (e) => {
            if (e.button !== 0 || this.loadedEntries.length === 0) return;
            const t = e.target as HTMLElement;
            if (t.closest("input")) return;
            const row = t.closest<HTMLElement>(".tree-row.folder, .tree-item");
            const key = row ? this.vfsRowKey(row) : null;
            if (!key) return;
            this.vfsDrag = { key, x: e.clientX, y: e.clientY, pointerId: e.pointerId, active: false, ghost: null, target: null };
        });
        document.addEventListener("pointermove", (e) => {
            const d = this.vfsDrag;
            if (!d) return;
            if (!(e.buttons & 1)) { this.vfsEndDrag(); return; }
            if (!d.active) {
                if (Math.hypot(e.clientX - d.x, e.clientY - d.y) < 6) return;
                d.active = true;
                if (!this.vfsSel.has(d.key)) { this.vfsSel = new Set([d.key]); this.vfsSelAnchor = d.key; this.vfsPaintSelection(); }
                try { tree.setPointerCapture(d.pointerId); } catch { /* capture is best-effort */ }
                const ghost = document.createElement("div");
                ghost.className = "vfs-drag-ghost";
                ghost.textContent = this.t("vfs_drag_items", [String(this.vfsSelectionItems().length)]);
                document.body.appendChild(ghost);
                d.ghost = ghost;
            }
            if (d.ghost) { d.ghost.style.left = `${e.clientX + 14}px`; d.ghost.style.top = `${e.clientY + 10}px`; }
            if (e.clientX <= 0 || e.clientY <= 0 || e.clientX >= window.innerWidth - 1 || e.clientY >= window.innerHeight - 1) {
                this.vfsStartDragOut();
                return;
            }
            d.target = this.vfsDropTargetAt(document.elementFromPoint(e.clientX, e.clientY));
            this.vfsHighlightTarget(d.target);
        });
        // Leaving the viewport with the button held hands the drag to the OS (drag-out)
        document.documentElement.addEventListener("pointerleave", () => {
            if (this.vfsDrag?.active) this.vfsStartDragOut();
        });
        document.addEventListener("pointerup", () => {
            const d = this.vfsDrag;
            if (!d) return;
            const target = d.active ? d.target : null;
            const wasActive = d.active;
            this.vfsEndDrag();
            if (wasActive) {
                this.vfsSuppressClick = true;
                setTimeout(() => { this.vfsSuppressClick = false; }, 0);
            }
            if (target) this.vfsMoveSelectionTo(target.folder);
        });

        // Delete = queue delete, F2 = rename, Esc = cancel a row drag
        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape" && this.vfsDrag) { this.vfsEndDrag(); return; }
            if (e.key !== "Delete" && e.key !== "F2") return;
            if (!document.getElementById("list")?.classList.contains("active")) return;
            const t = e.target as HTMLElement;
            if (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable) return;
            if (!document.getElementById("conflict-dialog")?.classList.contains("hidden")) return;
            if (this.vfsSel.size === 0 || !this.vfsCanEdit()) return;
            e.preventDefault();
            if (e.key === "Delete") this.vfsDeleteSelection();
            else this.vfsRenameSelection();
        });

        // Right-click on tree items → unified context menu
        tree.addEventListener("contextmenu", (e) => {
            if (!this.currentArchive) return;
            const row = (e.target as HTMLElement).closest<HTMLElement>(".tree-item, .tree-row");
            if (!row) return;
            e.preventDefault();
            const path = row.dataset.path ?? "";
            const rowKey = this.vfsRowKey(row);
            if (rowKey && !this.vfsSel.has(rowKey)) {
                this.vfsSel = new Set([rowKey]);
                this.vfsSelAnchor = rowKey;
                this.vfsPaintSelection();
            }
            // Build a synthetic entry so showContextMenu can work
            const syntheticEntry = this.loadedEntries.find(en => en.name === path) ?? {
                name: path, source_archive: this.currentArchive, salt_used: "",
                entries_salt_used: "", original_size: 0, raw_size: 0,
                offset: 0, checksum: 0, flags: 0, key: [], iv0: 0, h_off: 0, mode: ""
            } as AggregateEntry;
            this.showContextMenu(e, syntheticEntry);
            // Selection-aware actions (folders and multi-select)
            const isFolder = row.classList.contains("folder");
            const extractBtn = document.getElementById("menu-extract");
            if (extractBtn && isFolder) extractBtn.style.display = "none";
            const extractSel = document.getElementById("menu-extract-sel");
            if (extractSel) {
                extractSel.style.display = "block";
                extractSel.onclick = () => this.vfsExtractSelection();
            }
            const canEdit = this.vfsCanEdit();
            const renameBtn = document.getElementById("menu-rename");
            const deleteBtn = document.getElementById("menu-delete");
            if (renameBtn) {
                renameBtn.style.display = canEdit && this.vfsSel.size === 1 ? "block" : "none";
                renameBtn.onclick = () => this.vfsRenameSelection();
            }
            if (deleteBtn) {
                deleteBtn.style.display = canEdit ? "block" : "none";
                deleteBtn.onclick = () => this.vfsDeleteSelection();
            }
        });

        // Merge archive button
        document.getElementById("btn-vfs-merge")?.addEventListener("click", async () => {
            if (!this.vfsCanEdit()) return;
            try {
                const { open } = await import("./platform/dialog");
                const chosen = await open({ filters: [{ name: this.t("dlg_filter_archive"), extensions: ["it", "pack"] }] });
                if (!chosen) return;
                const srcPath = typeof chosen === "string" ? chosen : (chosen as any).path ?? chosen[0];
                await this.vfsQueueMerge(srcPath);
            } catch (err) {
                this.log(this.t("log_vfs_merge_error", [String(err)]), "error");
            }
        });

        // Apply button
        document.getElementById("btn-vfs-apply")?.addEventListener("click", async () => {
            if (!this.currentArchive || this.vfsPending.length === 0) return;
            const btn = document.getElementById("btn-vfs-apply")!;
            btn.textContent = this.t("vfs_applying");
            btn.setAttribute("disabled", "true");
            this.log(this.t("log_vfs_applying", [String(this.vfsPending.length), this.currentArchive]), "info");
            try {
                const result = await invoke("apply_vfs_changes", {
                    archive: this.currentArchive,
                    key: null,
                    changes: this.vfsPending,
                }) as any;
                this.vfsPending = [];
                this.renderVfsPending();
                this.log(this.t("log_vfs_applied", [String(result.changes), JSON.stringify(result.stats)]), "info");
                // Reload the archive listing
                await this.listArchive(this.currentArchive);
            } catch (err) {
                this.log(this.t("log_vfs_apply_failed", [String(err)]), "error");
            }
            btn.textContent = this.t("btn_vfs_apply");
            btn.removeAttribute("disabled");
        });

        // Reset button
        document.getElementById("btn-vfs-reset")?.addEventListener("click", () => {
            const count = this.vfsPending.length;
            this.vfsPending = [];
            this.renderVfsPending();
            // Re-render tree without pending overlays
            const items = document.querySelectorAll<HTMLElement>(".tree-item, .tree-row");
            items.forEach(i => { i.classList.remove("vfs-delete", "vfs-add", "vfs-rename"); });
            this.log(this.t("log_vfs_reset", [String(count)]), "info");
        });

        // Show toolbar only when an archive is loaded
        const showToolbar = () => {
            if (this.currentArchive) toolbar.classList.remove("hidden");
        };
        document.getElementById("btn-browse-list")?.addEventListener("click", showToolbar);
    }

    /** Fire-and-forget: persist vfsPending to <archive>.pending.json. */
    private savePendingChanges() {
        if (!this.currentArchive) return;
        invoke("save_pending_changes", {
            archive: this.currentArchive,
            changes: this.vfsPending,
        }).catch((e: unknown) => { console.warn("[VFS] Could not persist pending changes:", e); this.log(this.t("log_vfs_save_failed", [String(e)]), "warn"); });
    }

    private renderVfsPending() {
        const badge = document.getElementById("vfs-pending-badge");
        if (badge) badge.textContent = this.t("vfs_pending_count", [String(this.vfsPending.length)]);
        // Persist to disk (fire-and-forget)
        this.savePendingChanges();
        // Overlay tree items with pending-change decorations
        const tree = document.getElementById("file-tree")!;
        // Reset existing overlays
        tree.querySelectorAll<HTMLElement>(".tree-item, .tree-row").forEach(r => {
            r.classList.remove("vfs-delete", "vfs-add", "vfs-rename");
        });
        for (const ch of this.vfsPending) {
            if (ch.op === "delete") {
                const el = tree.querySelector<HTMLElement>(`[data-path="${ch.path}"]`);
                if (el) el.classList.add("vfs-delete");
            } else if (ch.op === "rename") {
                const el = tree.querySelector<HTMLElement>(`[data-path="${ch.from}"]`);
                if (el) el.classList.add("vfs-rename");
            }
        }
        // Show "add" badges at the bottom of the tree
        const existing = tree.querySelectorAll(".vfs-add-item");
        existing.forEach(e => e.remove());
        for (const ch of this.vfsPending) {
            if (ch.op === "add") {
                const row = document.createElement("div");
                row.className = "tree-item vfs-add vfs-add-item";
                row.textContent = `+ ${ch.dest}`;
                tree.appendChild(row);
            }
        }
    }

    // ── VFS tree helpers (selection, drag & drop, moves) ─────────────────────────

    /** Archive paths use `/`, `\` or the regional `¥`/`₩` separators; compare with `/`. */
    private vfsNorm(p: string): string { return p.replace(/[\\¥₩]/g, "/").replace(/^\/+/, ""); }
    private vfsKey(p: string): string { return this.vfsNorm(p).toLowerCase(); }
    private vfsBase(p: string): string { const n = this.vfsNorm(p).replace(/\/+$/, ""); return n.slice(n.lastIndexOf("/") + 1); }
    /** Parent folder with a trailing `/`, or "" at the root. */
    private vfsParent(p: string): string { const n = this.vfsNorm(p).replace(/\/+$/, ""); const i = n.lastIndexOf("/"); return i < 0 ? "" : n.slice(0, i + 1); }

    /** Editing needs a single .it/.pack (not a full-sequence folder view). */
    private vfsCanEdit(): boolean {
        const a = this.currentArchive.toLowerCase();
        return a.endsWith(".it") || a.endsWith(".pack");
    }

    private vfsKeyOf(e: AggregateEntry): string | null {
        return e.source_archive ? (e.salt_used === "N/A" || e.salt_used === "Search/Default" || !e.salt_used ? null : e.salt_used) : null;
    }

    private vfsRowKey(row: HTMLElement): string | null {
        if (row.classList.contains("vfs-add-item")) return null;
        const p = row.dataset.path;
        if (p === undefined || p === "") return null;
        return (row.classList.contains("folder") ? "d:" : "f:") + p;
    }

    private vfsVisibleRows(): HTMLElement[] {
        const tree = document.getElementById("file-tree");
        if (!tree) return [];
        return Array.from(tree.querySelectorAll<HTMLElement>(".tree-row.folder, .tree-item"))
            .filter(r => !r.classList.contains("vfs-add-item") && r.offsetParent !== null);
    }

    private vfsPaintSelection() {
        const tree = document.getElementById("file-tree");
        if (!tree) return;
        tree.querySelectorAll<HTMLElement>(".tree-row.folder, .tree-item").forEach(r => {
            const k = this.vfsRowKey(r);
            r.classList.toggle("vfs-sel", !!k && this.vfsSel.has(k));
        });
    }

    /** Selected entries, each with the path it keeps relative to its parent folder
     *  (a selected folder brings everything under it, under the folder's own name). */
    private vfsSelectionItems(): Array<{ entry: AggregateEntry; rel: string; folder: string | null }> {
        const out = new Map<string, { entry: AggregateEntry; rel: string; folder: string | null }>();
        const keys = Array.from(this.vfsSel);
        const folders = keys.filter(k => k.startsWith("d:")).map(k => k.slice(2)).sort((a, b) => a.length - b.length);
        for (const f of folders) {
            const prefix = this.vfsKey(f).replace(/\/?$/, "/");
            const name = this.vfsBase(f);
            for (const e of this.loadedEntries) {
                const k = this.vfsKey(e.name);
                if (!k.startsWith(prefix) || out.has(e.name)) continue;
                out.set(e.name, { entry: e, rel: name + "/" + this.vfsNorm(e.name).slice(prefix.length), folder: f });
            }
        }
        const fileKeys = keys.filter(k => k.startsWith("f:"));
        const byName = fileKeys.length ? new Map(this.loadedEntries.map(e => [e.name, e] as const)) : new Map<string, AggregateEntry>();
        for (const k of fileKeys) {
            const e = byName.get(k.slice(2));
            if (e && !out.has(e.name)) out.set(e.name, { entry: e, rel: this.vfsBase(e.name), folder: null });
        }
        return Array.from(out.values());
    }

    /** Folder (with trailing `/`, "" = root) under an element of the tree, or null outside the tree. */
    private vfsDropTargetAt(el: Element | null): { folder: string; row: HTMLElement | null } | null {
        const tree = document.getElementById("file-tree");
        if (!el || !tree || !tree.contains(el)) return null;
        const row = el.closest<HTMLElement>(".tree-row.folder, .tree-item");
        if (row && row.classList.contains("folder") && row.dataset.path) {
            return { folder: this.vfsNorm(row.dataset.path) + "/", row };
        }
        if (row && row.dataset.path && !row.classList.contains("vfs-add-item")) {
            const parentRow = row.closest(".tree-node")?.querySelector<HTMLElement>(":scope > .tree-row.folder") ?? null;
            return { folder: this.vfsParent(row.dataset.path), row: parentRow };
        }
        return { folder: "", row: null };
    }

    private vfsHighlightTarget(target: { folder: string; row: HTMLElement | null } | null) {
        const tree = document.getElementById("file-tree");
        if (!tree) return;
        tree.querySelectorAll(".vfs-drop-target").forEach(r => r.classList.remove("vfs-drop-target"));
        tree.classList.toggle("vfs-drop-active", !!target);
        if (target?.row) target.row.classList.add("vfs-drop-target");
    }

    private vfsEndDrag() {
        const d = this.vfsDrag;
        this.vfsDrag = null;
        if (!d) return;
        d.ghost?.remove();
        try { document.getElementById("file-tree")?.releasePointerCapture(d.pointerId); } catch { /* not captured */ }
        this.vfsHighlightTarget(null);
    }

    /** Explorer drag hover: Tauri reports physical pixels, the DOM wants CSS pixels. */
    private vfsExternalHover(pos: { x: number; y: number } | null | undefined) {
        const listVisible = document.getElementById("list")?.classList.contains("active");
        if (!pos || !listVisible || !this.vfsCanEdit()) { this.vfsHighlightTarget(null); return; }
        const dpr = window.devicePixelRatio || 1;
        this.vfsHighlightTarget(this.vfsDropTargetAt(document.elementFromPoint(pos.x / dpr, pos.y / dpr)));
    }

    /** Explorer drop onto the tree: queue adds (and merges). Returns false when the
     *  drop is not for the List tab tree, so the caller opens the file as before. */
    private async vfsHandleExternalDrop(paths: string[], pos: { x: number; y: number } | undefined): Promise<boolean> {
        this.vfsHighlightTarget(null);
        if (!pos || !document.getElementById("list")?.classList.contains("active") || !this.vfsCanEdit()) return false;
        const dpr = window.devicePixelRatio || 1;
        const target = this.vfsDropTargetAt(document.elementFromPoint(pos.x / dpr, pos.y / dpr));
        if (!target) return false;
        const toAdd: string[] = [];
        for (const p of paths) {
            const lp = p.toLowerCase();
            if (lp.endsWith(".it") || lp.endsWith(".pack")) {
                const name = p.split(/[\\/]/).pop() || p;
                const merge = await ask(this.t("vfs_drop_archive_prompt", [name]), {
                    title: this.t("vfs_drop_archive_title"),
                    okLabel: this.t("vfs_drop_merge"),
                    cancelLabel: this.t("vfs_drop_add_file"),
                });
                if (merge) { await this.vfsQueueMerge(p); continue; }
            }
            toAdd.push(p);
        }
        if (toAdd.length === 0) return true;
        let items: Array<{ local: string; rel: string; size: number; mtime: number }>;
        try {
            items = await invoke("vfs_stat_paths", { paths: toAdd }) as typeof items;
        } catch (err) {
            this.log(this.t("msg_error_fmt", [String(err)]), "error");
            return true;
        }
        const cands = items.map(it => ({
            destPath: target.folder + it.rel, srcSize: it.size, srcMtime: it.mtime, srcLabel: it.local, localPath: it.local,
        }));
        const resolved = await this.resolveConflicts(cands);
        if (!resolved) { this.log(this.t("log_vfs_cancelled"), "info"); return true; }
        const ok = await this.vfsValidatePaths(resolved.map(r => r.destPath));
        let n = 0;
        resolved.forEach((r, i) => {
            if (!ok[i]) return;
            this.vfsPending.push({ op: "add", dest: r.destPath, local_src: r.localPath, size: r.srcSize, mtime: r.srcMtime });
            n++;
        });
        if (n > 0) this.renderVfsPending();
        this.log(this.t("log_vfs_queued_add", [String(n), target.folder || "/"]), "info");
        return true;
    }

    /** Validate destination entry paths with the core rules; logs and returns per-path ok. */
    private async vfsValidatePaths(paths: string[]): Promise<boolean[]> {
        if (paths.length === 0) return [];
        try {
            const errs = await invoke("vfs_validate_entry_paths", { paths }) as Array<string | null>;
            return errs.map((err) => {
                if (err) this.log(this.t("log_vfs_invalid_path", [err]), "error");
                return !err;
            });
        } catch (err) {
            this.log(this.t("msg_error_fmt", [String(err)]), "error");
            return paths.map(() => false);
        }
    }

    /** Queue a rename, folding it into an earlier pending rename of the same entry. */
    private vfsPushRename(from: string, to: string) {
        const k = this.vfsKey(from);
        const prev = this.vfsPending.find(ch => ch.op === "rename" && this.vfsKey(ch.from) === k);
        if (prev) prev.to = to;
        else this.vfsPending.push({ op: "rename", from, to });
    }

    /** Move the selected rows into `folder` ("" = root, else trailing `/`). */
    private async vfsMoveSelectionTo(folder: string) {
        if (!this.vfsCanEdit()) return;
        const items = this.vfsSelectionItems();
        const fk = folder.toLowerCase();
        for (const k of this.vfsSel) {
            if (k.startsWith("d:") && fk.startsWith(this.vfsKey(k.slice(2)) + "/")) {
                this.log(this.t("log_vfs_move_into_self"), "error");
                return;
            }
        }
        const archMtime = await this.vfsArchiveMtime();
        const cands = items
            .map(it => ({ destPath: folder + it.rel, srcSize: it.entry.original_size, srcMtime: archMtime, srcLabel: it.entry.name, from: it.entry.name }))
            .filter(c => this.vfsKey(c.destPath) !== this.vfsKey(c.from));
        if (cands.length === 0) return;
        const moving = new Set(cands.map(c => this.vfsKey(c.from)));
        const resolved = await this.resolveConflicts(cands, moving);
        if (!resolved) { this.log(this.t("log_vfs_cancelled"), "info"); return; }
        const ok = await this.vfsValidatePaths(resolved.map(r => r.destPath));
        let n = 0;
        resolved.forEach((r, i) => { if (ok[i]) { this.vfsPushRename(r.from, r.destPath); n++; } });
        if (n > 0) this.renderVfsPending();
        this.log(this.t("log_vfs_queued_move", [String(n), folder || "/"]), "info");
    }

    private vfsDeleteSelection() {
        if (!this.vfsCanEdit()) return;
        const items = this.vfsSelectionItems();
        for (const it of items) {
            const k = this.vfsKey(it.entry.name);
            this.vfsPending = this.vfsPending.filter(ch => !(ch.op === "rename" && this.vfsKey(ch.from) === k));
            if (!this.vfsPending.some(ch => ch.op === "delete" && this.vfsKey(ch.path) === k)) {
                this.vfsPending.push({ op: "delete", path: it.entry.name });
            }
        }
        if (items.length > 0) this.renderVfsPending();
        this.log(this.t("log_vfs_queued_delete", [String(items.length)]), "info");
    }

    /** F2 / context menu rename: a file gets a new full path, a folder a new folder path. */
    private async vfsRenameSelection() {
        if (!this.vfsCanEdit() || this.vfsSel.size !== 1) return;
        const key = Array.from(this.vfsSel)[0];
        const isFolder = key.startsWith("d:");
        const oldPath = this.vfsNorm(key.slice(2));
        const input = prompt(this.t(isFolder ? "prompt_rename_folder" : "prompt_rename_path"), oldPath);
        if (!input) return;
        const newPath = this.vfsNorm(input.trim()).replace(/\/+$/, "");
        if (!newPath || this.vfsKey(newPath) === this.vfsKey(oldPath)) return;
        const archMtime = await this.vfsArchiveMtime();
        let cands: Array<{ destPath: string; srcSize: number; srcMtime: number; srcLabel: string; from: string }>;
        if (isFolder) {
            const prefix = this.vfsKey(oldPath) + "/";
            if ((this.vfsKey(newPath) + "/").startsWith(prefix)) { this.log(this.t("log_vfs_move_into_self"), "error"); return; }
            cands = this.loadedEntries
                .filter(e => this.vfsKey(e.name).startsWith(prefix))
                .map(e => ({ destPath: newPath + "/" + this.vfsNorm(e.name).slice(prefix.length), srcSize: e.original_size, srcMtime: archMtime, srcLabel: e.name, from: e.name }));
        } else {
            const e = this.loadedEntries.find(en => en.name === key.slice(2));
            if (!e) return;
            cands = [{ destPath: newPath, srcSize: e.original_size, srcMtime: archMtime, srcLabel: e.name, from: e.name }];
        }
        const resolved = await this.resolveConflicts(cands, new Set(cands.map(c => this.vfsKey(c.from))));
        if (!resolved) { this.log(this.t("log_vfs_cancelled"), "info"); return; }
        const ok = await this.vfsValidatePaths(resolved.map(r => r.destPath));
        let n = 0;
        resolved.forEach((r, i) => { if (ok[i]) { this.vfsPushRename(r.from, r.destPath); n++; } });
        if (n > 0) this.renderVfsPending();
    }

    private vfsExtractRequest(items: Array<{ entry: AggregateEntry; rel: string }>) {
        return items.map(it => ({
            archive: it.entry.source_archive || this.currentArchive,
            entry: it.entry.name,
            rel: it.rel,
            key: this.vfsKeyOf(it.entry),
        }));
    }

    /** "Extract selected…": write the selection (folders keep their structure) into a chosen folder. */
    private async vfsExtractSelection() {
        const items = this.vfsSelectionItems();
        if (items.length === 0) return;
        const dest = await open({ directory: true });
        if (!dest || Array.isArray(dest)) return;
        try {
            const n = await invoke("vfs_extract_entries", { items: this.vfsExtractRequest(items), dest }) as number;
            this.log(this.t("log_vfs_extracted_sel", [String(n), dest]), "success");
        } catch (err) {
            this.log(this.t("msg_error_fmt", [String(err)]), "error");
        }
    }

    /** The row drag left the window: extract the selection to temp and start a native OS drag. */
    private vfsStartDragOut() {
        const d = this.vfsDrag;
        if (!d?.active) return;
        this.vfsEndDrag();
        const items = this.vfsSelectionItems();
        if (items.length === 0) return;
        this.log(this.t("log_vfs_drag_out", [String(items.length)]), "info");
        invoke("vfs_drag_out", { items: this.vfsExtractRequest(items) })
            .catch((err: unknown) => this.log(this.t("log_vfs_drag_out_failed", [String(err)]), "error"));
    }

    /** The open archive's modified time (ms). Archive entries carry no timestamps. */
    private async vfsArchiveMtime(path: string = this.currentArchive): Promise<number> {
        try {
            const st = await invoke("vfs_stat_paths", { paths: [path] }) as Array<{ mtime: number }>;
            return st[0]?.mtime ?? 0;
        } catch { return 0; }
    }

    /** Queue a merge of another archive, asking about each entry that already exists. */
    private async vfsQueueMerge(srcPath: string) {
        if (!this.vfsCanEdit()) return;
        let res: PackListResponse;
        try {
            res = await invoke("list_pack_contents", { input: srcPath, key: null }) as PackListResponse;
        } catch (err) {
            this.log(this.t("log_vfs_merge_error", [String(err)]), "error");
            return;
        }
        const srcMtime = await this.vfsArchiveMtime(srcPath);
        const cands = res.entries.map(e => ({
            destPath: this.vfsNorm(e.name), srcSize: e.original_size, srcMtime, srcLabel: e.name, srcName: e.name,
        }));
        const resolved = await this.resolveConflicts(cands);
        if (!resolved) { this.log(this.t("log_vfs_cancelled"), "info"); return; }
        const ok = await this.vfsValidatePaths(resolved.map(r => r.destPath));
        const kept = new Set<string>();
        const rename: Record<string, string> = {};
        resolved.forEach((r, i) => {
            if (!ok[i]) return;
            kept.add(r.srcName);
            if (this.vfsKey(r.destPath) !== this.vfsKey(r.srcName)) rename[this.vfsNorm(r.srcName)] = r.destPath;
        });
        const skip = cands.filter(c => !kept.has(c.srcName)).map(c => this.vfsNorm(c.srcName));
        this.vfsPending.push({ op: "merge", src_archive: srcPath, skip, rename });
        this.renderVfsPending();
        this.log(this.t("log_vfs_queued_merge", [srcPath, this.currentArchive]), "info");
        if (skip.length > 0 || Object.keys(rename).length > 0) {
            this.log(this.t("log_vfs_merge_decisions", [String(skip.length), String(Object.keys(rename).length)]), "info");
        }
    }

    // ── VFS Conflict Resolution ──────────────────────────────────────────────────

    /** Entries as they will be after the pending changes (key → path/size/mtime). */
    private vfsVirtualEntries(archMtime: number): Map<string, { path: string; size: number; mtime: number }> {
        const m = new Map<string, { path: string; size: number; mtime: number }>();
        for (const e of this.loadedEntries) m.set(this.vfsKey(e.name), { path: this.vfsNorm(e.name), size: e.original_size, mtime: archMtime });
        for (const ch of this.vfsPending) {
            if (ch.op === "delete") m.delete(this.vfsKey(ch.path));
            else if (ch.op === "rename") {
                const v = m.get(this.vfsKey(ch.from));
                m.delete(this.vfsKey(ch.from));
                m.set(this.vfsKey(ch.to), { path: this.vfsNorm(ch.to), size: v?.size ?? 0, mtime: v?.mtime ?? archMtime });
            } else if (ch.op === "add") {
                m.set(this.vfsKey(ch.dest), { path: this.vfsNorm(ch.dest), size: Number(ch.size ?? 0), mtime: Number(ch.mtime ?? 0) });
            }
        }
        return m;
    }

    /** "name (1).ext" not yet taken in the destination folder. */
    private vfsSuggestName(destPath: string, taken: (k: string) => boolean): string {
        const folder = this.vfsParent(destPath);
        const base = this.vfsBase(destPath);
        const dot = base.indexOf(".", 1);
        const stem = dot > 0 ? base.slice(0, dot) : base;
        const ext = dot > 0 ? base.slice(dot) : "";
        for (let i = 1; ; i++) {
            const name = `${stem} (${i})${ext}`;
            if (!taken(this.vfsKey(folder + name))) return name;
        }
    }

    /** FileZilla-style "Target file already exists" handling. Candidates whose
     *  destination is free pass through; for collisions the user picks overwrite /
     *  overwrite if newer / overwrite if size differs / rename / skip, optionally for
     *  the rest of the queue. Returns the candidates to apply (renamed ones carry the
     *  new destPath), or null when the user cancels the whole operation.
     *  `leaving` are entries that move away in this same operation. */
    private async resolveConflicts<T extends { destPath: string; srcSize?: number; srcMtime?: number; srcLabel?: string }>(
        candidates: T[], leaving: Set<string> = new Set()
    ): Promise<T[] | null> {
        const archMtime = await this.vfsArchiveMtime();
        const virt = this.vfsVirtualEntries(archMtime);
        leaving.forEach(k => virt.delete(k));
        const batch = new Map<string, { path: string; size: number; mtime: number }>();
        const existing = (k: string) => batch.get(k) ?? virt.get(k);
        const taken = (k: string) => !!existing(k);
        const total = candidates.filter(c => taken(this.vfsKey(c.destPath))).length;
        let seen = 0;
        let always: VfsConflictAction | null = null;
        const result: T[] = [];

        for (const c of candidates) {
            let cur: T = c;
            for (;;) {
                const k = this.vfsKey(cur.destPath);
                const tgt = existing(k);
                const claim = () => { batch.set(this.vfsKey(cur.destPath), { path: cur.destPath, size: cur.srcSize ?? 0, mtime: cur.srcMtime ?? 0 }); result.push(cur); };
                if (!tgt) { claim(); break; }
                if (cur === c) seen++;
                let action: VfsConflictAction | null = always;
                let newName: string | undefined;
                if (!action) {
                    const choice = await this.showConflictDialog({
                        destPath: cur.destPath,
                        srcLabel: cur.srcLabel ?? cur.destPath,
                        srcSize: cur.srcSize, srcMtime: cur.srcMtime,
                        tgtSize: tgt.size, tgtMtime: tgt.mtime,
                        suggested: this.vfsSuggestName(cur.destPath, taken),
                        hasMore: total - seen > 0,
                    });
                    if (choice.action === "cancel") return null;
                    action = choice.action;
                    newName = choice.newName;
                    if (choice.applyAll) always = action;
                }
                if (action === "overwrite") { claim(); break; }
                if (action === "newer") { if ((cur.srcMtime ?? 0) > tgt.mtime) claim(); break; }
                if (action === "size") { if ((cur.srcSize ?? -1) !== tgt.size) claim(); break; }
                if (action === "rename") {
                    const name = (newName && newName.trim()) || this.vfsSuggestName(cur.destPath, taken);
                    cur = { ...cur, destPath: this.vfsParent(cur.destPath) + this.vfsNorm(name) };
                    continue; // re-check: a typed name may collide too
                }
                break; // skip
            }
        }
        return result;
    }

    /** Show the conflict dialog for one file and wait for the user's choice. */
    private showConflictDialog(info: {
        destPath: string; srcLabel: string; srcSize?: number; srcMtime?: number;
        tgtSize: number; tgtMtime: number; suggested: string; hasMore: boolean;
    }): Promise<{ action: VfsConflictAction | "cancel"; newName?: string; applyAll: boolean }> {
        return new Promise((resolve) => {
            const ctrl = new AbortController();
            const { signal } = ctrl;

            const overlay     = document.getElementById("conflict-dialog")!;
            const applyAllRow = document.getElementById("conflict-apply-all-row") as HTMLElement;
            const applyAllCb  = document.getElementById("conflict-apply-all") as HTMLInputElement;
            const renameInput = document.getElementById("conflict-rename-input") as HTMLInputElement;
            const btnOk       = document.getElementById("conflict-btn-ok")!;
            const btnCancel   = document.getElementById("conflict-btn-cancel")!;
            const radios      = Array.from(overlay.querySelectorAll<HTMLInputElement>('input[name="conflict-action"]'));

            const fmtDate = (ms?: number) => ms ? new Date(ms).toLocaleString() : this.t("conflict_unknown");
            const fmtSize = (n?: number) => n === undefined ? this.t("conflict_unknown") : `${this.formatBytes(n)} (${n.toLocaleString()})`;
            document.getElementById("conflict-filename")!.textContent = info.destPath;
            document.getElementById("conflict-src-name")!.textContent = info.srcLabel;
            document.getElementById("conflict-src-info")!.textContent = `${fmtSize(info.srcSize)} · ${fmtDate(info.srcMtime)}`;
            document.getElementById("conflict-tgt-name")!.textContent = info.destPath;
            document.getElementById("conflict-tgt-info")!.textContent = `${fmtSize(info.tgtSize)} · ${fmtDate(info.tgtMtime)}`;

            renameInput.value = info.suggested;
            // Keep the previously chosen action selected, like FileZilla
            if (!radios.some(r => r.checked)) radios[0].checked = true;
            const syncRename = () => {
                renameInput.classList.toggle("conflict-dim", !radios.some(r => r.checked && r.value === "rename"));
            };
            syncRename();
            applyAllRow.classList.toggle("hidden", !info.hasMore);
            applyAllCb.checked = false;

            overlay.classList.remove("hidden");
            btnOk.focus();

            const finish = (action: VfsConflictAction | "cancel") => {
                ctrl.abort();
                overlay.classList.add("hidden");
                const newName = action === "rename" ? (renameInput.value.trim() || info.suggested) : undefined;
                // "Always rename" auto-numbers the rest, so a typed name only applies once
                resolve({ action, newName, applyAll: action !== "cancel" && applyAllCb.checked });
            };
            const selected = (): VfsConflictAction => (radios.find(r => r.checked)?.value as VfsConflictAction) ?? "overwrite";

            radios.forEach(r => r.addEventListener("change", syncRename, { signal }));
            renameInput.addEventListener("focus", () => {
                const r = radios.find(x => x.value === "rename");
                if (r) { r.checked = true; syncRename(); }
            }, { signal });
            btnOk.addEventListener("click", () => finish(selected()), { signal });
            btnCancel.addEventListener("click", () => finish("cancel"), { signal });
            overlay.addEventListener("keydown", (e: KeyboardEvent) => {
                if (e.key === "Enter") { e.preventDefault(); finish(selected()); }
                else if (e.key === "Escape") { e.preventDefault(); finish("cancel"); }
            }, { signal });
        });
    }

    private async listArchive(archivePath: string) {
        // Helper: re-run the list command for the given archive and rebuild tree
        const listInput = document.getElementById("list-input") as HTMLInputElement | null;
        if (listInput) listInput.value = archivePath;
        // Simulate clicking list (trigger the existing list flow)
        document.getElementById("tab-list")?.click();
        // Trigger the existing load flow by dispatching a fake event on the list input
        listInput?.dispatchEvent(new Event("list-reload", { bubbles: true }));
    }

    // ── Job queue tab ────────────────────────────────────────────────────────────

    private jobs: JobEntry[] = [];
    private jobsRunning = false;

    private setupJobQueue() {
        document.getElementById("btn-jobs-add")?.addEventListener("click", () => this.jobsAdd());
        document.getElementById("btn-jobs-run-all")?.addEventListener("click", () => this.jobsRunAll());
        document.getElementById("btn-jobs-clear-done")?.addEventListener("click", () => this.jobsClearDone());

        const updateJobHints = (type: string) => {
            const inp = document.getElementById("jobs-input") as HTMLInputElement;
            const out = document.getElementById("jobs-output") as HTMLInputElement;
            const hints: Record<string, [string, string]> = {
                "extract":   ["features_archive_label",  "jobs_hint_output_folder"],
                "pack":      ["jobs_hint_source_folder", "jobs_hint_output_archive"],
                "differ":    ["jobs_hint_base_archive",  "jobs_hint_modified_archive"],
                "merge":     ["jobs_hint_source_folder", "jobs_hint_output_archive"],
                "apply-mod": ["jobs_hint_mod_file",      "jobs_hint_target_archive"],
            };
            const [h1, h2] = hints[type] ?? ["jobs_input_placeholder", "jobs_output_placeholder"];
            if (inp) { inp.placeholder = this.t(h1); inp.dataset.i18nPlaceholder = h1; }
            if (out) { out.placeholder = this.t(h2); out.dataset.i18nPlaceholder = h2; }
        };
        const typeSelect = document.getElementById("jobs-type-select") as HTMLSelectElement;
        typeSelect?.addEventListener("change", () => updateJobHints(typeSelect.value));
        updateJobHints(typeSelect?.value ?? "extract");

        document.getElementById("btn-jobs-browse-input")?.addEventListener("click", async () => {
            const { open } = await import("./platform/dialog");
            const type = (document.getElementById("jobs-type-select") as HTMLSelectElement).value;
            const archiveFilter = { name: this.t("dlg_filter_archives"), extensions: ["it", "pack"] };
            const modFilter = { name: this.t("dlg_filter_mod_files"), extensions: ["mod"] };
            let selected: string | string[] | null = null;
            if (type === "extract" || type === "differ") {
                selected = await open({ filters: [archiveFilter] });
            } else if (type === "apply-mod") {
                selected = await open({ filters: [modFilter] });
            } else {
                selected = await open({ directory: true });
            }
            if (selected && !Array.isArray(selected)) {
                (document.getElementById("jobs-input") as HTMLInputElement).value = selected as string;
            }
        });

        document.getElementById("btn-jobs-browse-output")?.addEventListener("click", async () => {
            const { open, save } = await import("./platform/dialog");
            const type = (document.getElementById("jobs-type-select") as HTMLSelectElement).value;
            let path: string | null = null;
            if (type === "pack" || type === "merge") {
                path = await save({ filters: [{ name: this.t("dlg_filter_archives"), extensions: ["it"] }] });
            } else if (type === "differ") {
                path = await save({ filters: [{ name: this.t("dlg_filter_patch"), extensions: ["patch"] }] });
            } else {
                const sel = await open({ directory: true });
                path = (sel && !Array.isArray(sel)) ? sel as string : null;
            }
            if (path) (document.getElementById("jobs-output") as HTMLInputElement).value = path;
        });
    }

    private jobsAdd() {
        const type = (document.getElementById("jobs-type-select") as HTMLSelectElement).value as JobEntry["type"];
        const input = (document.getElementById("jobs-input") as HTMLInputElement).value.trim();
        const output = (document.getElementById("jobs-output") as HTMLInputElement).value.trim();
        const key = (document.getElementById("jobs-key") as HTMLInputElement).value.trim() || undefined;

        if (!input || !output) return;

        this.log(this.t("log_jobs_added", [this.t(`job_type_${type.replace("-","_")}`), input, output]), "info");
        const job: JobEntry = {
            id: Date.now() + Math.random(),
            type,
            input,
            output,
            key,
            status: "pending",
            progress: 0,
            log: "",
        };
        this.jobs.push(job);
        this.renderJob(job);
        document.getElementById("jobs-empty-msg")?.classList.add("hidden");
        const badge = document.getElementById("jobs-count-badge")!;
        badge.textContent = `(${this.jobs.length})`;

        // Clear inputs
        (document.getElementById("jobs-input") as HTMLInputElement).value = "";
        (document.getElementById("jobs-output") as HTMLInputElement).value = "";
    }

    private renderJob(job: JobEntry) {
        const list = document.getElementById("jobs-list")!;
        const row = document.createElement("div");
        row.className = "job-row";
        row.id = `job-${job.id}`;
        const typeLabel = this.t(`job_type_${job.type.replace("-","_")}`) || job.type;
        const fname = job.input.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || job.input;
        row.innerHTML = `
            <div class="job-header">
                <span class="job-type-badge ${job.type}">${typeLabel}</span>
                <span class="job-path" title="${job.input}">${fname}</span>
                <span class="job-status" id="job-status-${job.id}">${this.t("status_pending") || "pending"}</span>
                <div class="job-actions">
                    <button class="tab-btn" data-job-run="${job.id}">${this.t("btn_run") || "Run"}</button>
                    <button class="tab-btn" data-job-remove="${job.id}">✕</button>
                </div>
            </div>
            <div class="job-progress-bar"><div class="job-progress-fill" id="job-prog-${job.id}" style="width:0%"></div></div>
            <div class="job-log" id="job-log-${job.id}"></div>`;

        row.querySelector(`[data-job-run="${job.id}"]`)?.addEventListener("click", () => this.runJob(job));
        row.querySelector(`[data-job-remove="${job.id}"]`)?.addEventListener("click", () => {
            this.jobs = this.jobs.filter(j => j.id !== job.id);
            row.remove();
            const badge = document.getElementById("jobs-count-badge")!;
            badge.textContent = `(${this.jobs.length})`;
            if (this.jobs.length === 0) document.getElementById("jobs-empty-msg")?.classList.remove("hidden");
        });

        list.appendChild(row);
    }

    private async runJob(job: JobEntry) {
        if (job.status === "running") return;
        job.status = "running";
        this.updateJobUI(job, "running", 0, this.t("patcher_starting"));

        const row = document.getElementById(`job-${job.id}`)!;
        row.className = "job-row running";

        // Listen for progress events from this operation
        const progressHandler = (payload: any) => {
            if (payload?.total > 0) {
                const pct = Math.round((payload.current / payload.total) * 100);
                this.updateJobUI(job, "running", pct, payload.msg || "");
            }
        };

        try {
            const { listen } = await import("./platform/event");
            const unlisten = await listen("progress", (e) => progressHandler(e.payload));

            if (job.type === "extract") {
                await invoke("extract_pack_to", {
                    input: job.input, output: job.output,
                    key: job.key || null, filters: [] as string[],
                });
            } else if (job.type === "pack" || job.type === "merge") {
                await invoke("create_archive", {
                    input: job.input, output: job.output,
                    key: job.key || "", wrapData: false,
                });
            } else if (job.type === "differ") {
                // input = base archive, output = modified archive, patch = base + ".patch"
                const patchOut = job.input.replace(/\.(it|pack)$/i, ".patch");
                await invoke("create_patch", {
                    base: job.input, modified: job.output,
                    output: patchOut, key: job.key || "",
                });
            } else if (job.type === "apply-mod") {
                // job.input is a path to a .mod file; apply_mod needs its raw
                // TOML text (mod_toml), not a path — load it first.
                const modToml = await invoke("load_mod_file", { path: job.input }) as string;
                await invoke("apply_mod", {
                    modToml, archive: job.output,
                    key: job.key || null,
                });
            }

            unlisten();
            job.status = "done";
            this.updateJobUI(job, "done", 100, this.t("jobs_completed"));
            row.className = "job-row done";
            this.log(this.t("log_jobs_completed", [this.t(`job_type_${job.type.replace("-","_")}`), job.input]), "info");
        } catch (e: any) {
            job.status = "error";
            this.updateJobUI(job, "error", 0, this.t("msg_error_fmt", [String(e)]));
            row.className = "job-row error";
            this.log(this.t("log_jobs_failed", [this.t(`job_type_${job.type.replace("-","_")}`), String(e)]), "error");
        }
    }

    private updateJobUI(job: JobEntry, status: string, pct: number, log: string) {
        const statusEl = document.getElementById(`job-status-${job.id}`);
        const progEl = document.getElementById(`job-prog-${job.id}`);
        const logEl = document.getElementById(`job-log-${job.id}`);
        if (statusEl) statusEl.textContent = this.t(`status_${status}`);
        if (progEl) {
            progEl.style.width = `${pct}%`;
            progEl.className = `job-progress-fill ${status === "done" ? "done" : status === "error" ? "error" : ""}`;
        }
        if (logEl) logEl.textContent = log;
    }

    private async jobsRunAll() {
        if (this.jobsRunning) return;
        this.jobsRunning = true;
        const pending = this.jobs.filter(j => j.status === "pending");
        this.log(this.t("log_jobs_run_all", [String(pending.length)]), "info");
        const LIMIT = 4;
        let running = 0, idx = 0;
        await new Promise<void>(resolve => {
            const next = () => {
                while (running < LIMIT && idx < pending.length) {
                    running++;
                    this.runJob(pending[idx++]).finally(() => {
                        running--;
                        if (idx < pending.length) next();
                        else if (running === 0) resolve();
                    });
                }
                if (idx >= pending.length && running === 0) resolve();
            };
            next();
        });
        this.jobsRunning = false;
    }

    private jobsClearDone() {
        const done = this.jobs.filter(j => j.status === "done" || j.status === "error");
        for (const job of done) {
            document.getElementById(`job-${job.id}`)?.remove();
        }
        this.jobs = this.jobs.filter(j => j.status !== "done" && j.status !== "error");
        const badge = document.getElementById("jobs-count-badge")!;
        badge.textContent = `(${this.jobs.length})`;
        if (this.jobs.length === 0) document.getElementById("jobs-empty-msg")?.classList.remove("hidden");
    }

    // ── Features editor tab ─────────────────────────────────────────────────────

    private featuresData: any | null = null;
    private featuresModified = false;

    private setupFeaturesEditor() {
        document.getElementById("btn-features-browse")?.addEventListener("click", async () => {
            const { open } = await import("./platform/dialog");
            const file = await open({ filters: [{ name: this.t("dlg_filter_archives"), extensions: ["it", "pack"] }] });
            if (file && !Array.isArray(file)) {
                (document.getElementById("features-archive") as HTMLInputElement).value = file as string;
            }
        });

        document.getElementById("btn-features-load")?.addEventListener("click", () => this.loadFeatures());
        document.getElementById("btn-features-save")?.addEventListener("click", () => this.saveFeatures());

        document.getElementById("features-search")?.addEventListener("input", (e) => {
            this.filterFeaturesList((e.target as HTMLInputElement).value.trim().toLowerCase());
        });
    }

    private async loadFeatures() {
        const archive = (document.getElementById("features-archive") as HTMLInputElement).value.trim();
        const keyEl = (document.getElementById("features-key") as HTMLInputElement).value.trim();
        const key = keyEl || null;
        if (!archive) { this.setFeaturesStatus(this.t("features_select_archive"), "error"); return; }

        this.setFeaturesStatus(this.t("preview_loading"), "busy");
        const btn = document.getElementById("btn-features-load") as HTMLButtonElement;
        btn.disabled = true;

        this.log(this.t("log_features_loading", [archive]), "info");
        try {
            const data = await invoke("get_features_from_archive", { archive, key }) as any;
            this.featuresData = data;
            this.featuresModified = false;
            this.renderFeatures();
            const loadedMsg = this.t("features_loaded", [String(data.features.length), String(data.servers.length)]);
            this.setFeaturesStatus(loadedMsg, "ok");
            this.log(`${this.t("log_tag_features")} ${loadedMsg}`, "info");
            document.getElementById("btn-features-save")?.classList.remove("hidden");
        } catch (e: any) {
            this.setFeaturesStatus(this.t("features_load_failed", [String(e)]), "error");
            this.log(`${this.t("log_tag_features")} ${this.t("features_load_failed", [String(e)])}`, "error");
        } finally {
            btn.disabled = false;
        }
    }

    private async saveFeatures() {
        if (!this.featuresData) return;
        if (this.featuresModified) {
            document.getElementById("btn-features-save")?.classList.remove("unsaved");
        }
        const archive = (document.getElementById("features-archive") as HTMLInputElement).value.trim();
        const keyEl = (document.getElementById("features-key") as HTMLInputElement).value.trim();
        const key = keyEl || null;

        this.log(this.t("log_features_saving", [archive]), "info");
        this.setFeaturesStatus(this.t("features_saving"), "busy");
        const btn = document.getElementById("btn-features-save") as HTMLButtonElement;
        btn.disabled = true;

        try {
            const result = await invoke("save_features_to_archive", {
                archive,
                key,
                featuresJson: JSON.stringify(this.featuresData),
            }) as any;
            this.featuresModified = false;
            const savedMsg = this.t("features_saved", [String(result.features), String(result.bytes)]);
            this.setFeaturesStatus(savedMsg, "ok");
            this.log(`${this.t("log_tag_features")} ${savedMsg}`, "info");
        } catch (e: any) {
            this.setFeaturesStatus(this.t("features_save_failed", [String(e)]), "error");
            this.log(`${this.t("log_tag_features")} ${this.t("features_save_failed", [String(e)])}`, "error");
        } finally {
            btn.disabled = false;
        }
    }

    private renderFeatures() {
        if (!this.featuresData) return;

        // Servers
        const serversCard = document.getElementById("features-servers-card")!;
        const serversList = document.getElementById("features-servers-list")!;
        serversCard.classList.remove("hidden");
        serversList.innerHTML = "";
        for (const s of this.featuresData.servers) {
            const row = document.createElement("div");
            row.className = "features-server-row";
            row.innerHTML = `<span>ID ${s.server_id}</span><b>${s.name}</b><span>${s.region}</span><span>${this.t("features_channel_short", [String(s.channel)])}</span>`;
            serversList.appendChild(row);
        }

        // Features
        const listCard = document.getElementById("features-list-card")!;
        listCard.classList.remove("hidden");
        const badge = document.getElementById("features-count-badge")!;
        badge.textContent = `(${this.featuresData.features.length})`;
        this.renderFeatureRows(this.featuresData.features);
    }

    private renderFeatureRows(features: any[]) {
        const list = document.getElementById("features-list")!;
        list.innerHTML = "";
        for (let fi = 0; fi < features.length; fi++) {
            const f = features[fi];
            const row = document.createElement("div");
            row.className = "feature-row";
            row.dataset.featureIdx = String(fi);

            const hashSpan = document.createElement("span");
            hashSpan.className = "feature-hash";
            hashSpan.textContent = f.hash_hex;
            row.appendChild(hashSpan);

            // Readable name from the embedded feature-name list, when the hash is known.
            const nameSpan = document.createElement("span");
            nameSpan.className = "feature-name";
            nameSpan.textContent = f.name ?? "";
            if (f.name) nameSpan.title = f.name;
            row.appendChild(nameSpan);

            const condsDiv = document.createElement("div");
            condsDiv.className = "feature-conds";

            if (f.conditions.length === 0) {
                const empty = document.createElement("span");
                empty.style.cssText = "opacity:.3;font-size:11px;";
                empty.textContent = this.t("features_no_conditions");
                condsDiv.appendChild(empty);
            } else {
                for (let ci = 0; ci < f.conditions.length; ci++) {
                    const cond = f.conditions[ci];
                    if (!cond) continue;
                    const tag = document.createElement("span");
                    tag.className = "feature-cond-tag";
                    tag.textContent = cond;
                    tag.title = this.t("features_toggle_cond", [String(ci)]);
                    tag.dataset.featureIdx = String(fi);
                    tag.dataset.condIdx = String(ci);
                    tag.addEventListener("click", () => this.toggleFeatureCondition(fi, ci, tag));
                    condsDiv.appendChild(tag);
                }
            }
            row.appendChild(condsDiv);
            list.appendChild(row);
        }
    }

    private toggleFeatureCondition(featureIdx: number, condIdx: number, tag: HTMLElement) {
        if (!this.featuresData) return;
        const feature = this.featuresData.features[featureIdx];
        const cond = feature.conditions[condIdx];
        if (tag.classList.contains("removed")) {
            // Restore: cond was cleared, restore original
            const original = tag.dataset.original || cond;
            feature.conditions[condIdx] = original;
            tag.textContent = original;
            tag.classList.remove("removed");
        } else {
            // Remove: clear the condition string
            tag.dataset.original = cond;
            feature.conditions[condIdx] = "";
            tag.classList.add("removed");
        }
        this.featuresModified = true;
        // Update save button to indicate unsaved changes
        const saveBtn = document.getElementById("btn-features-save");
        if (saveBtn) saveBtn.classList.add("unsaved");
    }

    private filterFeaturesList(query: string) {
        if (!this.featuresData) return;
        if (!query) {
            this.renderFeatureRows(this.featuresData.features);
            return;
        }
        const filtered = this.featuresData.features.filter((f: any) =>
            f.hash_hex.includes(query) ||
            (f.name ?? "").toLowerCase().includes(query) ||
            f.conditions.some((c: string) => c.toLowerCase().includes(query))
        );
        this.renderFeatureRows(filtered);
        const badge = document.getElementById("features-count-badge")!;
        badge.textContent = `(${filtered.length} / ${this.featuresData.features.length})`;
    }

    private setFeaturesStatus(msg: string, type: "ok" | "error" | "busy" | "idle") {
        const el = document.getElementById("features-status")!;
        el.textContent = msg;
        el.classList.remove("hidden");
        const colours: Record<string, string> = { ok: "#4ade80", error: "#f87171", busy: "#facc15", idle: "#9ca3af" };
        el.style.color = colours[type] ?? colours.idle;
    }

    // ── Launcher tab ────────────────────────────────────────────────────────────

    private launcherSession: { access_token: string; g_access_token: string; session_token: string; hashed_user_id: string; tpa?: boolean; [k: string]: any } | null = null;
    /** Pending MFA challenge from an email/password login (submit the code with launcher_login_otp). */
    /** Legacy localStorage key of the full session (secrets): only read once to migrate
     *  it into the profile store, then removed. The session now lives in memory. */
    private readonly LAUNCHER_SESSION_KEY = "nexon_session";

    /** Keep a session the backend refreshed in place (401 → autologin), if it returned one.
     *  A refresh also renews the NxLSession: store it on the active profile with its new expiry. */
    private keepRefreshedSession(session: any): void {
        if (!session || !this.launcherSession) return;
        // Guard: ignore a refresh of a DIFFERENT account so a background autologin of another profile cannot hijack the active launch session or overwrite another profile token.
        if (this.launcherSession.hashed_user_id && session.hashed_user_id && this.launcherSession.hashed_user_id !== session.hashed_user_id) return;
        const expiresIn = session.refreshed_expires_in;
        if (expiresIn) {
            // Persist once; don't send the marker back on later calls.
            delete session.refreshed_expires_in;
            if (this.activeProfileId && session.session_token) {
                invoke("launcher_update_profile_session", {
                    id: this.activeProfileId,
                    sessionToken: session.session_token,
                    expiresIn,
                }).catch(() => {});
                this.noteProfileExpiry(this.activeProfileId, expiresIn);
            }
        }
        this.launcherSession = session;
    }
    private launcherProfiles: any[] = [];
    private activeProfileId: string | null = null;
    private activeProfileLoginIp: string = "";
    private activeProfileLoginPort: number = 0;
    private activeProfileIsOfficial: boolean = true;
    private profileEditorMode: "new" | "edit" | null = null;
    /** Profile selected in the Settings > Launcher Profiles manager (the select box
     *  next to + / edit / reset / delete). Those buttons act on this profile; it is
     *  independent from the active profile used by the Launcher tab (`activeProfileId`),
     *  so managing one account never changes which account is launched. */
    private manageProfileId = "";
    private workerBars: Map<number, HTMLElement> = new Map();

    private setupLauncher() {
        // Move a session older versions kept in localStorage into the profile store,
        // then load profiles from the backend.
        this.profilesReady = this.migrateLegacySession().finally(() => this.loadProfiles()).catch(() => {});
        this.startSessionKeepAlive();

        // Login / logout / launch
        document.getElementById("btn-launcher-login")?.addEventListener("click", () => this.launcherDoLogin());
    document.getElementById("btn-launcher-open-nexon")?.addEventListener("click", () => this.openNexonLauncher());
    document.getElementById("btn-launcher-release-pipes")?.addEventListener("click", () => this.releaseNexonPipes());
        document.getElementById("btn-launcher-logout")?.addEventListener("click", () => this.launcherDoLogout());
        document.getElementById("btn-launcher-launch")?.addEventListener("click", () => this.launcherDoLaunch());
        document.getElementById("btn-launcher-launch-all")?.addEventListener("click", () => this.launcherDoLaunchAll());
        document.getElementById("btn-launcher-import-session")?.addEventListener("click", () => this.launcherImportSession());
        document.getElementById("btn-launcher-installs")?.addEventListener("click", () => this.checkAllInstalls("launcher-installs-panel"));
        document.getElementById("btn-reset-login-cache")?.addEventListener("click", async () => {
            // Clearing the WebView2 profile also wipes this page's local storage
            // (Recent Activity, 3D view settings): keep a copy and put it back.
            const saved: Record<string, string> = {};
            try {
                for (let i = 0; i < localStorage.length; i++) {
                    const k = localStorage.key(i);
                    if (k !== null) saved[k] = localStorage.getItem(k) ?? "";
                }
            } catch { /* storage unavailable */ }
            try {
                const n = await invoke<number>("reset_login_cache");
                // The clear finishes in the background: restore after it has run.
                await new Promise(r => setTimeout(r, 1500));
                try { for (const [k, v] of Object.entries(saved)) localStorage.setItem(k, v); } catch { /* storage unavailable */ }
                this.log(`${this.t("log_tag_launcher")} ${this.t("log_login_cache_reset", [String(n)])}`, "success");
            } catch (e) {
                this.log(`${this.t("log_tag_launcher")} ${this.t("msg_error_fmt", [String(e)])}`, "error");
            }
        });

        document.getElementById("btn-launcher-check-update")?.addEventListener("click", async () => {
            const gp = this.config.patcher_game_path;
            if (gp) { await this.checkGameUpdate(gp); return; }
            const statusEl = document.getElementById("launcher-update-status")!;
            statusEl.textContent = this.t("patcher_set_path_first");
            statusEl.className = "launcher-update-status error";
            statusEl.classList.remove("hidden");
        });

        // Profile manager selection (Settings > Launcher): picks the profile that
        // + / edit / reset / delete act on. Changes apply to that profile; it does
        // not change the active profile used by the Launcher tab.
        document.getElementById("launcher-profile-select")?.addEventListener("change", (e) => {
            this.manageProfileId = (e.target as HTMLSelectElement).value;
        });

        // Profile quick-select on main Launcher page
        document.getElementById("launcher-page-profile-select")?.addEventListener("change", (e) => {
            const sel = e.target as HTMLSelectElement;
            const id = sel.value;
            if (id === App.NEW_PROFILE_OPTION) {
                sel.value = this.activeProfileId || "";
                this.openProfileManager(true);
                return;
            }
            this.selectProfile(id);
        });
        document.getElementById("btn-launcher-manage-profiles")?.addEventListener("click", () => this.openProfileManager(false));

        // Profile buttons
        document.getElementById("btn-profile-detect")?.addEventListener("click", () => this.detectLauncherProfiles());
        document.getElementById("btn-profile-new")?.addEventListener("click", () => this.openProfileEditor("new"));
        document.getElementById("btn-profile-edit")?.addEventListener("click", () => {
            if (this.managedProfileId()) this.openProfileEditor("edit");
            else this.setLauncherStatus(this.t("launcher_no_profiles"), "error");
        });
        document.getElementById("btn-profile-reset")?.addEventListener("click", () => {
            if (this.managedProfileId()) this.resetManagedProfile();
            else this.setLauncherStatus(this.t("launcher_no_profiles"), "error");
        });
        document.getElementById("btn-profile-delete")?.addEventListener("click", () => this.deleteActiveProfile());
        document.getElementById("btn-profile-save")?.addEventListener("click", () => this.saveProfileEditor());
        document.getElementById("btn-profile-cancel")?.addEventListener("click", () => this.closeProfileEditor());
        this.setupProfileEditorFields();

        // Server dropdown (Launcher tab) and server list (Settings > Launcher)
        document.getElementById("launcher-server-select")?.addEventListener("change", (e) => {
            const sel = e.target as HTMLSelectElement;
            if (sel.value === App.NEW_SERVER_OPTION) {
                sel.value = this.config.launcher_server_id || "";
                this.openServerManager(true);
                return;
            }
            this.selectServer(sel.value);
        });
        document.getElementById("btn-launcher-manage-servers")?.addEventListener("click", () => this.openServerManager(false));
        document.getElementById("btn-server-add")?.addEventListener("click", () => this.openServerModal(null));
        document.getElementById("server-modal-cancel")?.addEventListener("click", () => this.closeServerModal());
        document.getElementById("server-modal-save")?.addEventListener("click", () => this.saveServerModal());
        this.renderServers();

        // Browse buttons
        document.getElementById("btn-profile-browse")?.addEventListener("click", async () => {
            const { open } = await import("./platform/dialog");
            const dir = await open({ directory: true });
            if (dir && !Array.isArray(dir)) {
                (document.getElementById("launcher-profile-client-dir") as HTMLInputElement).value = dir as string;
            }
        });
    }

    /** One-time migration: a full session in localStorage (older versions) is used for
     *  this run, saved to the selected profile (if that has none stored), and removed
     *  from localStorage once a profile holds it. */
    private async migrateLegacySession(): Promise<void> {
        let saved: string | null = null;
        try { saved = localStorage.getItem(this.LAUNCHER_SESSION_KEY); } catch { return; }
        if (!saved) return;
        const drop = () => { try { localStorage.removeItem(this.LAUNCHER_SESSION_KEY); } catch {} };
        let session: any;
        try { session = JSON.parse(saved); } catch { drop(); return; }
        if (!session?.session_token) { drop(); return; }
        if (!this.launcherSession) {
            this.launcherSession = session;
            this.updateLauncherUI(true);
            this.fetchLauncherVersion();
        }
        try {
            const result = await invoke("launcher_list_profiles") as { profiles: any[], active_id: string } | any[];
            const profiles: any[] = Array.isArray(result) ? result : (result.profiles || []);
            const activeId = (Array.isArray(result) ? "" : result.active_id) || profiles[0]?.id || "";
            const profile = profiles.find(p => p.id === activeId);
            if (!profile) return; // no profile yet: migrate on a later start
            // A profile that already stores a session keeps it (it may be newer).
            if (!profile.has_session) {
                const saved = await invoke("launcher_save_profile_session", { id: profile.id, session, expiresIn: 0 })
                    .catch(() => null) as { profileId: string; switched: boolean; name: string } | null;
                await this.adoptSessionOwner(profile.id, saved);
            }
            drop();
        } catch (e) {
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_save_to_profile_failed", [String(e)])}`, "warn");
        }
    }

    /** Hook textarea -> id of its status line. */
    private hookValidators = new Map<HTMLTextAreaElement, string>();
    private hookValidateTimers = new Map<string, number>();

    /** Ask the backend whether a hook command can run, debounced on input and on blur. */
    private setupHookValidation(el: HTMLTextAreaElement | null, statusId: string) {
        if (!el) return;
        this.hookValidators.set(el, statusId);
        const run = () => { void this.renderHookStatus(el, statusId); };
        el.addEventListener("blur", run);
        el.addEventListener("input", () => {
            const pending = this.hookValidateTimers.get(statusId);
            if (pending !== undefined) window.clearTimeout(pending);
            this.hookValidateTimers.set(statusId, window.setTimeout(run, 400));
        });
    }

    private revalidateAllHooks() {
        this.hookValidators.forEach((statusId, el) => { void this.renderHookStatus(el, statusId); });
    }

    /** Green when the hook resolves, orange with a localized reason when it will fail.
     *  The backend `detail` is English debug text and is never shown as UI text. */
    private async renderHookStatus(el: HTMLTextAreaElement, statusId: string) {
        const box = document.getElementById(statusId);
        if (!box) return;
        const cmd = el.value.trim();
        if (!cmd) {
            box.textContent = "";
            box.className = "hook-status";
            box.removeAttribute("title");
            return;
        }
        let verdict: { code: string; level: string; detail?: string };
        try {
            verdict = await invoke("validate_hook", { cmd }) as { code: string; level: string; detail?: string };
        } catch {
            // Backend without the command: say nothing rather than warn wrongly.
            box.textContent = "";
            box.className = "hook-status";
            return;
        }
        if (!box.isConnected) return;
        const ok = verdict.level === "ok";
        const key = "hook_status_" + verdict.code;
        const localized = this.t(key);
        box.textContent = localized && localized !== key
            ? localized
            : ok ? this.t("hook_status_ok") : this.t("hook_status_warn_generic");
        box.className = "hook-status " + (ok ? "ok" : "warn");
    }

    private async loadProfiles() {
        try {
            const result = await invoke("launcher_list_profiles") as { profiles: any[], active_id: string } | any[];
            let profiles: any[];
            let storedActiveId = "";
            if (Array.isArray(result)) {
                profiles = result;
            } else {
                profiles = result.profiles || [];
                storedActiveId = result.active_id || "";
            }
            this.launcherProfiles = profiles;
            // A reload follows a login, which may have saved a token.
            this.noAutologinToken.clear();

            // Prefer stored active_id, fall back to previously selected, then first profile
            const activeId = storedActiveId || this.activeProfileId || this.launcherProfiles[0]?.id || "";
            let active = this.launcherProfiles.find(p => p.id === activeId) || this.launcherProfiles[0];
            // An official profile that was never signed in can't launch: start on one that
            // is signed in instead (the user can still pick any profile).
            const signedIn = (p: any) => p?.is_official !== false && p.session_valid && !this.profileSessionExpired(p);
            if (!storedActiveId && active && active.is_official !== false && !active.has_session) {
                active = this.launcherProfiles.find(signedIn) || active;
            }
            if (active) this.activeProfileId = active.id;
            // Keep the manager selection on a profile that still exists.
            if (!this.launcherProfiles.some(p => p.id === this.manageProfileId)) {
                this.manageProfileId = this.activeProfileId || "";
            }

            this.renderProfileSelect();
            this.promptIfNoUsableProfile();

            if (active) {
                this.applyProfileToUI(active);
                if (this.launcherSession) {
                    // already signed in this run (e.g. reload right after a login)
                } else if (await this.restoreProfileSession(active)) {
                    // stored session accepted, renewed by Nexon, or kept during maintenance
                } else if (await this.promptReloginAfterRestore(active)) {
                    // Nexon refused to renew it: one re-login prompt shown
                } else if (active.auto_login && active.session_valid) {
                    await this.autologinProfile(active.id);
                }
            } else {
                // No profiles — try to auto-fill client dir from registry
                try {
                    const info = await invoke("get_mabi_version_local") as { client_dir?: string } | null;
                    if (info?.client_dir) {
                        const el = document.getElementById("launcher-client-dir") as HTMLInputElement;
                        if (el && !el.value) el.value = info.client_dir;
                    }
                } catch (_) {}
                this.updateModsProfileTarget();
            }
        } catch (e) {
            this.log(`${this.t("log_tag_launcher")} ${this.t("launcher_detect_failed", [String(e)])}`, "warn");
        }
    }

    private renderProfileSelect() {
        const selIds = ["launcher-profile-select", "launcher-page-profile-select"];
        for (const selId of selIds) {
            const sel = document.getElementById(selId) as HTMLSelectElement;
            if (!sel) continue;
            sel.innerHTML = "";
            if (this.launcherProfiles.length === 0) {
                const none = document.createElement("option");
                none.value = "";
                none.dataset.i18n = "launcher_no_profiles";
                none.textContent = this.t("launcher_no_profiles");
                sel.appendChild(none);
                continue;
            }
            // Settings manager select reflects the profile being managed; the
            // Launcher tab select reflects the active profile used to launch.
            const selectedId = selId === "launcher-profile-select"
                ? (this.manageProfileId || this.activeProfileId)
                : this.activeProfileId;
            for (const p of this.launcherProfiles) {
                const opt = document.createElement("option");
                opt.value = p.id;
                opt.textContent = this.profileOptionLabel(p);
                if (p.id === selectedId) opt.selected = true;
                sel.appendChild(opt);
            }
        }
        // Launcher page: a last entry that opens the profile editor.
        const pageSel = document.getElementById("launcher-page-profile-select") as HTMLSelectElement | null;
        if (pageSel) {
            const add = document.createElement("option");
            add.value = App.NEW_PROFILE_OPTION;
            add.dataset.i18n = "launcher_profile_new_option";
            add.textContent = this.t("launcher_profile_new_option");
            pageSel.appendChild(add);
        }
        this.startProfileExpiryTimer();
    }

    /** Profile list entry: name, email, type, session badge and session time left. */
    private profileOptionLabel(p: any): string {
        const expired = this.profileSessionExpired(p);
        const typeBadge = p.profile_type && p.profile_type !== "nexon" ? ` [${p.profile_type}]` : "";
        const emailPart = p.email ? ` (${p.email})` : "";
        // Custom servers don't use a Nexon session: no sign-in state for them.
        if (p.is_official === false) return `${p.name}${emailPart}${typeBadge}`;
        const signedIn = p.session_valid && !expired;
        const state = signedIn ? `✓ ${this.t("launcher_profile_state_ok")}`
            : p.has_session ? `⚠ ${this.t("launcher_profile_state_expired")}`
            : this.t("launcher_profile_state_none");
        const left = this.formatSessionTime(sessionTime(
            { signedIn, session_started_at: p.session_started_at, session_expires_at: p.session_expires_at },
            Date.now() / 1000, this.config.launcher_show_time_logged_in ?? true));
        return `${p.name}${emailPart}${typeBadge} · ${state}${left ? ` (${left})` : ""}`;
    }

    /** Localized label for [`sessionTime`]: "for 2h 15m", "for 0m" (sign-in time
     *  unknown), "5h 44m" left, "Expired", or "". Spans follow profile::format_expiry. */
    private formatSessionTime(st: ReturnType<typeof sessionTime>): string {
        if (st.kind === "none") return "";
        if (st.kind === "left" && st.secs <= 0) return this.t("launcher_expiry_expired");
        const n = st.secs;
        const d = Math.floor(n / 86400), h = Math.floor((n % 86400) / 3600), m = Math.floor((n % 3600) / 60);
        const span = d > 0 ? this.t("launcher_expiry_dh", [String(d), String(h)])
            : h > 0 ? this.t("launcher_expiry_hm", [String(h), String(m)])
            : m > 0 || (st.kind === "since" && !st.known) ? this.t("launcher_expiry_m", [String(m)])
            : this.t("launcher_expiry_lt1m");
        return st.kind === "since" ? this.t("launcher_signed_in_for", [span]) : span;
    }

    /** Nexon's session length, or (with the fallback setting on) `assumed` seconds
     *  when Nexon gave none; 0 = unknown. */
    private sessionSecs(fromNexon: number | undefined, assumed: number): number {
        if (fromNexon && fromNexon > 0) return fromNexon;
        return this.config.launcher_session_fallback ? assumed : 0;
    }

    /** True when the profile's stored session is past its recorded expiry (unknown = no). */
    private profileSessionExpired(p: any): boolean {
        return !!p?.has_session && !!p.session_expires_at && p.session_expires_at <= Date.now() / 1000;
    }

    private profileExpiryTimer: number | null = null;
    private sessionKeepAliveTimer: number | null = null;
    /** Profiles whose autologin found no saved session token this run. */
    private noAutologinToken = new Set<string>();

    /** While the app runs, renew the active profile's session when it has under an
     *  hour left (autologin), so it never lapses. A session with no known expiry is
     *  renewed once 6 h have passed since it was last saved. Browser (Google) logins
     *  cannot be renewed by Nexon and are left alone. */
    private startSessionKeepAlive() {
        if (this.sessionKeepAliveTimer !== null) return;
        this.sessionKeepAliveTimer = window.setInterval(async () => {
            const id = this.activeProfileId;
            const p = id ? this.launcherProfiles.find(x => x.id === id) : null;
            if (!p || p.is_official === false || !this.launcherSession || this.launcherSession.tpa) return;
            const now = Date.now() / 1000;
            const due = p.session_expires_at
                ? p.session_expires_at - now <= 3600
                : !!p.last_login_at && now - p.last_login_at >= 6 * 3600;
            // No saved token: autologin cannot renew it, so do not retry every 10 min.
            if (!due || this.noAutologinToken.has(p.id)) return;
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_session_renew", [p.name])}`, "info");
            await this.autologinProfile(p.id);
        }, 10 * 60_000);
    }

    /** Refresh the profile list's countdowns every 60 s (labels only; the selection stays). */
    private startProfileExpiryTimer() {
        if (this.profileExpiryTimer !== null) return;
        this.profileExpiryTimer = window.setInterval(() => this.refreshProfileLabels(), 60_000);
    }

    /** Rewrite the profile list labels (time left / time signed in); the selection stays. */
    private refreshProfileLabels() {
        for (const selId of ["launcher-profile-select", "launcher-page-profile-select"]) {
            const sel = document.getElementById(selId) as HTMLSelectElement | null;
            if (!sel) continue;
            for (const opt of Array.from(sel.options)) {
                const p = this.launcherProfiles.find(x => x.id === opt.value);
                if (p) opt.textContent = this.profileOptionLabel(p);
            }
        }
    }

    /** Record a new session expiry for a profile locally (the backend persisted it). */
    private noteProfileExpiry(id: string | null, expiresIn: number) {
        const p = id ? this.launcherProfiles.find(x => x.id === id) : null;
        if (!p) return;
        // 0 = Nexon gave no expiry: unknown.
        p.session_expires_at = expiresIn > 0 ? Math.floor(Date.now() / 1000) + expiresIn : 0;
        // The backend stamps last_login_at on every save; the keep-alive reads it.
        p.last_login_at = Math.floor(Date.now() / 1000);
        p.has_session = true;
        p.session_valid = true;
        for (const selId of ["launcher-profile-select", "launcher-page-profile-select"]) {
            const opt = Array.from((document.getElementById(selId) as HTMLSelectElement | null)?.options ?? []).find(o => o.value === p.id);
            if (opt) opt.textContent = this.profileOptionLabel(p);
        }
    }

    /** Settings > Launcher (profile list); `newProfile` also opens a blank profile editor. */
    private openProfileManager(newProfile: boolean) {
        document.getElementById("tab-settings")?.click();
        setTimeout(() => {
            (document.querySelector("[data-stab='launcher']") as HTMLElement)?.click();
            if (newProfile) this.openProfileEditor("new");
        }, 50);
    }

    /** A profile can launch: official needs a game folder; a custom server also needs its login IP. */
    private profileUsable(p: any): boolean {
        if (!p?.client_dir) return false;
        return p.is_official !== false || !!p.login_ip;
    }

    /** Once per app run: when no saved profile can launch, open the profile manager,
     *  scan for installed launchers and start a new profile. */
    private noUsableProfilePrompted = false;
    private promptIfNoUsableProfile() {
        if (this.noUsableProfilePrompted || this.launcherProfiles.some(p => this.profileUsable(p))) return;
        this.noUsableProfilePrompted = true;
        this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_no_usable_profile")}`, "warn");
        this.openProfileManager(true);
        void this.detectLauncherProfiles();
    }

    private applyProfileToUI(profile: any) {
        (document.getElementById("launcher-client-dir") as HTMLInputElement).value = profile.client_dir || "";
        // A profile made for a private server (older versions, Hyddwn import) picks that server.
        if (profile.is_official === false && profile.login_ip) {
            const srv = this.ensureServer(profile.name, profile.login_ip, profile.login_port, profile.chat_ip, profile.chat_port);
            this.selectServer(srv.id);
        } else {
            this.applyServerToUI();
        }
        this.showLaunchFolder();
        this.updateModsProfileTarget();
        this.syncLauncherLoginButton();
    }

    private activeProfile(): any | null {
        return this.launcherProfiles.find(p => p.id === this.activeProfileId) ?? null;
    }

    private syncLauncherLoginButton() {
        const active = this.activeProfile();
        const btnText = document.getElementById("btn-launcher-login-text");
        const hint = document.getElementById("launcher-login-hint");
        const isNexonImported = !!active?.is_launcher_imported && active.imported_from === "nexon_launcher";
        if (btnText) {
            btnText.textContent = this.t(isNexonImported ? "btn_launcher_refresh_imported" : "btn_launcher_login_nexon");
        }
        if (hint) {
            hint.textContent = this.t(isNexonImported ? "launcher_imported_login_hint" : "launcher_login_hint");
        }
    }

    /** Game folder of the selected profile, under the Client Profile dropdown. */
    private showLaunchFolder() {
        const badge = document.getElementById("launcher-profile-badge");
        if (!badge) return;
        const dir = (document.getElementById("launcher-client-dir") as HTMLInputElement | null)?.value || "";
        badge.textContent = dir || this.t("launcher_no_game_dir");
        badge.title = dir;
    }

    // ── Launcher servers ──────────────────────────────────────────────────────
    static readonly NEW_SERVER_OPTION = "__new_server__";
    private editingServerId: string | null = null;

    private launcherServers(): LauncherServer[] {
        if (!Array.isArray(this.config.launcher_servers)) this.config.launcher_servers = [];
        return this.config.launcher_servers;
    }

    private activeServer(): LauncherServer | null {
        const id = this.config.launcher_server_id || "";
        return id ? this.launcherServers().find(s => s.id === id) ?? null : null;
    }

    /** The saved server with this login address, created (and saved) when missing. */
    private ensureServer(name: string, ip: string, port?: number, chatIp?: string, chatPort?: number): LauncherServer {
        const p = port || 11000;
        const found = this.launcherServers().find(s => s.login_ip === ip && (s.login_port || 11000) === p);
        if (found) return found;
        const srv: LauncherServer = { id: `srv-${Date.now().toString(36)}`, name: name || ip, login_ip: ip, login_port: p, chat_ip: chatIp || "", chat_port: chatPort || 0 };
        this.launcherServers().push(srv);
        void this.saveConfig();
        this.renderServers();
        return srv;
    }

    private selectServer(id: string) {
        const known = !id || this.launcherServers().some(s => s.id === id);
        this.config.launcher_server_id = known ? id : "";
        void this.saveConfig();
        const sel = document.getElementById("launcher-server-select") as HTMLSelectElement | null;
        if (sel) sel.value = this.config.launcher_server_id || "";
        this.applyServerToUI();
    }

    /** Official server: Nexon sign-in shown. Private server: no sign-in, launch connects to its login address. */
    private applyServerToUI() {
        const srv = this.activeServer();
        this.activeProfileIsOfficial = !srv;
        this.activeProfileLoginIp = srv?.login_ip || "";
        this.activeProfileLoginPort = srv?.login_port || 0;
        const title = document.getElementById("launcher-title-text");
        if (title) title.textContent = srv ? srv.name : this.t("launcher_title");
        if (srv) {
            document.getElementById("launcher-login-card")?.classList.add("hidden");
            document.getElementById("launcher-session-card")?.classList.add("hidden");
            const dot = document.getElementById("launcher-status-dot");
            if (dot) dot.style.background = "var(--accent-cyan)";
            const st = document.getElementById("launcher-status-text");
            if (st) st.textContent = this.t("launcher_server_ready", [`${srv.login_ip}:${srv.login_port || 11000}`]);
        } else {
            this.updateLauncherUI(!!this.launcherSession);
        }
    }

    /** Fill the Server dropdown and the Settings > Launcher server list. */
    private renderServers() {
        const servers = this.launcherServers();
        const sel = document.getElementById("launcher-server-select") as HTMLSelectElement | null;
        if (sel) {
            sel.innerHTML = "";
            const official = document.createElement("option");
            official.value = "";
            official.textContent = this.t("launcher_server_official");
            sel.appendChild(official);
            for (const s of servers) {
                const opt = document.createElement("option");
                opt.value = s.id;
                opt.textContent = `${s.name} (${s.login_ip}:${s.login_port || 11000})`;
                sel.appendChild(opt);
            }
            const add = document.createElement("option");
            add.value = App.NEW_SERVER_OPTION;
            add.textContent = this.t("launcher_server_new_option");
            sel.appendChild(add);
            sel.value = this.activeServer()?.id || "";
        }
        const list = document.getElementById("server-profiles-list");
        if (list) {
            list.innerHTML = "";
            if (servers.length === 0) list.appendChild(elText("div", "launcher-field-hint", this.t("launcher_servers_none")));
            for (const s of servers) {
                const row = document.createElement("div");
                row.className = "server-row";
                row.appendChild(elText("span", "server-name", s.name));
                row.appendChild(elText("span", "server-addr", `${s.login_ip}:${s.login_port || 11000}`));
                const edit = elText("button", "tab-btn", this.t("btn_server_edit"));
                edit.addEventListener("click", () => this.openServerModal(s.id));
                const del = elText("button", "tab-btn", this.t("btn_server_delete"));
                del.addEventListener("click", () => this.deleteServer(s.id));
                row.appendChild(edit);
                row.appendChild(del);
                list.appendChild(row);
            }
        }
    }

    /** Settings > Launcher, scrolled to the server list; `add` also opens a blank server. */
    private openServerManager(add: boolean) {
        document.getElementById("tab-settings")?.click();
        setTimeout(() => {
            (document.querySelector("[data-stab='launcher']") as HTMLElement)?.click();
            document.getElementById("launcher-servers-card")?.scrollIntoView({ block: "start" });
            if (add) this.openServerModal(null);
        }, 50);
    }

    private openServerModal(id: string | null) {
        this.editingServerId = id;
        const s = id ? this.launcherServers().find(x => x.id === id) : null;
        const val = (elId: string, v: string) => { (document.getElementById(elId) as HTMLInputElement).value = v; };
        val("server-modal-name", s?.name || "");
        val("server-modal-login", s?.login_ip || "");
        val("server-modal-login-port", s?.login_port ? String(s.login_port) : "");
        val("server-modal-chatip", s?.chat_ip || "");
        val("server-modal-chatport", s?.chat_port ? String(s.chat_port) : "");
        document.getElementById("server-profile-modal")?.classList.remove("hidden");
        (document.getElementById("server-modal-name") as HTMLInputElement).focus();
    }

    private closeServerModal() {
        this.editingServerId = null;
        document.getElementById("server-profile-modal")?.classList.add("hidden");
    }

    private async saveServerModal() {
        const get = (elId: string) => (document.getElementById(elId) as HTMLInputElement).value.trim();
        const ip = get("server-modal-login");
        if (!ip) { (document.getElementById("server-modal-login") as HTMLInputElement).focus(); return; }
        const port = (n: string) => { const v = parseInt(n, 10); return v > 0 && v < 65536 ? v : 0; };
        const data = {
            name: get("server-modal-name") || ip,
            login_ip: ip,
            login_port: port(get("server-modal-login-port")) || 11000,
            chat_ip: get("server-modal-chatip"),
            chat_port: port(get("server-modal-chatport")),
        };
        const servers = this.launcherServers();
        const existing = this.editingServerId ? servers.find(s => s.id === this.editingServerId) : null;
        if (existing) Object.assign(existing, data);
        else servers.push({ id: `srv-${Date.now().toString(36)}`, ...data });
        await this.saveConfig();
        this.closeServerModal();
        this.renderServers();
        this.applyServerToUI();
        this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_server_saved", [data.name])}`, "info");
    }

    private async deleteServer(id: string) {
        const s = this.launcherServers().find(x => x.id === id);
        if (!s) return;
        if (!(await ask(this.t("launcher_server_delete_confirm", [s.name]), { title: this.t("btn_server_delete"), kind: "warning" }))) return;
        this.config.launcher_servers = this.launcherServers().filter(x => x.id !== id);
        if (this.config.launcher_server_id === id) this.config.launcher_server_id = "";
        await this.saveConfig();
        this.renderServers();
        this.applyServerToUI();
    }

    private async selectProfile(id: string) {
        const switched = id !== this.activeProfileId;
        this.activeProfileId = id;
        const profile = this.launcherProfiles.find(p => p.id === id);
        if (!profile) return;
        // Another account: never launch with the previous profile's session.
        if (switched && this.launcherSession) {
            this.launcherSession = null;
            this.updateLauncherUI(false);
            this.setLauncherStatus(this.t("launcher_status_idle"), "idle");
        }
        this.applyProfileToUI(profile);
        try { await invoke("launcher_set_active_profile", { id }); } catch {}
        if (await this.restoreProfileSession(profile)) return;
        if (await this.promptReloginAfterRestore(profile)) return;
        if (profile.auto_login && profile.session_valid) {
            await this.autologinProfile(id);
        }
    }

    /** Use the session stored on an official profile (checked, and refreshed when
     *  Nexon allows it, by the backend). Works for browser/SSO logins too, which
     *  autologin can't renew. True when the profile is now signed in. */
    private async restoreProfileSession(profile: any): Promise<boolean> {
        this.restoreReloginDetail = null;
        // An expired session is still tried: the backend asks Nexon to renew it,
        // and imported Nexon Launcher profiles can pull a fresh session from the launcher.
        if (profile?.is_official === false || (!profile?.has_session && !profile?.is_launcher_imported)) return false;
        try {
            const r = await invoke("launcher_restore_session", { id: profile.id }) as {
                session: any; expiresIn?: number; refreshedFrom?: string; maintenance?: { end: number; title: string };
            };
            if (!r?.session) return false;
            this.launcherSession = r.session;
            profile.has_session = true;
            profile.session_valid = true;
            if (r.expiresIn) this.noteProfileExpiry(profile.id, r.expiresIn);
            if (r.refreshedFrom) {
                this.renderProfileSelect();
                this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_refreshed_from_source", [profile.name || "?", r.refreshedFrom])}`, "info");
            }
            this.updateLauncherUI(true);
            if (r.maintenance) {
                // Nexon refuses every session during maintenance: this one is kept.
                const msg = this.maintenanceKeptText(r.maintenance.end);
                this.setLauncherStatus(msg, "error");
                this.log(`${this.t("log_tag_launcher")} ${msg}`, "warn");
                this.showMaintenance(true, r.maintenance.end);
                return true;
            }
            this.setLauncherStatus(this.t("launcher_status_ok"), "ok");
            this.fetchLauncherVersion();
            return true;
        } catch (e) {
            if (this.isReloginError(e)) {
                // The caller shows the one "log in again" message.
                this.restoreReloginDetail = this.cleanErr(e);
            } else {
                this.log(`${this.t("log_tag_launcher")} ${this.t("launcher_login_failed", [this.cleanErr(e)])}`, "warn");
            }
            return false;
        }
    }

    /** Set by restoreProfileSession when Nexon refused the stored session for good. */
    private restoreReloginDetail: string | null = null;

    /** After restoreProfileSession failed: when Nexon refused the stored session (401),
     *  promptRelogin clears leftover pipes/programs and retries the session once. If it
     *  is still refused, logging in / clearing the login cache is left to the user; the
     *  automatic re-login only runs when auto-login is on and the session simply passed
     *  its local expiry (no 401 seen yet). True when the caller should stop here. */
    private async promptReloginAfterRestore(p: any): Promise<boolean> {
        const detail = this.restoreReloginDetail;
        if (detail !== null) {
            await this.promptRelogin(detail);
            return true;   // handled: wait for the user to press Log in with Nexon (or Reset Cache)
        }
        if (!(p?.auto_login && this.profileSessionExpired(p) && p.is_official !== false)) return false;
        await this.promptRelogin();
        return true;
    }

    /** "Mabinogi is under maintenance until …; your session was kept." */
    private maintenanceKeptText(end: number): string {
        return end > 0
            ? this.t("launcher_maint_session_kept", [this.formatClock(end)])
            : this.t("launcher_maint_session_kept_noend");
    }

    /** Local date and time for unix seconds, e.g. "Oct 22, 9:00 AM". */
    private formatClock(unix: number): string {
        return new Date(unix * 1000).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
    }

    /** The Maintenance field: "No", "Yes", or "Yes, until <time>". */
    private showMaintenance(active: boolean, end: number) {
        const text = !active ? this.t("label_no")
            : end > 0 ? this.t("launcher_maint_until", [this.formatClock(end)])
            : this.t("label_yes");
        const el = document.getElementById("launcher-maintenance-value");
        if (el) el.textContent = text;
        return text;
    }

    private async autologinProfile(profileId: string) {
        this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_autologin_attempt", [profileId])}`, "info");
        try {
            const data = await invoke("launcher_load_profile", { id: profileId }) as any;
            const token = data.session_token_for_autologin;
            if (!token) {
                const p = this.launcherProfiles.find(x => x.id === profileId);
                if (p?.imported_from === "nexon_launcher") {
                    throw new Error("no saved session token");
                }
                if (!this.noAutologinToken.has(profileId)) this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_autologin_no_token")}`, "warn");
                this.noAutologinToken.add(profileId);
                return;
            }
            this.noAutologinToken.delete(profileId);
            this.setLauncherStatus(this.t("launcher_autologging"), "busy");
            const result = await invoke("launcher_autologin", { sessionToken: token, profileId }) as any;
            if (!result.session) throw new Error(this.t("launcher_err_session_refresh"));
            this.launcherSession = result.session;
            this.updateLauncherUI(true);
            this.setLauncherStatus(this.t("launcher_autologged"), "ok");
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_autologin_ok")}`, "info");
            this.fetchLauncherVersion();
            // Update session expiry in profile
            await invoke("launcher_update_profile_session", {
                id: profileId,
                sessionToken: result.session.session_token,
                expiresIn: this.sessionSecs(result.expiresIn, 86400),
            }).catch(() => {});
            this.noteProfileExpiry(profileId, this.sessionSecs(result.expiresIn, 86400));
        } catch (e: any) {
            const p = this.launcherProfiles.find(x => x.id === profileId);
            if (p?.imported_from === "nexon_launcher") {
                try {
                    const imp = await invoke("launcher_import_session", { profileId }) as { session: any; expiresIn?: number };
                    await this.adoptImportedSession(imp.session, imp.expiresIn);
                    this.setLauncherStatus(this.t("launcher_session_imported"), "ok");
                    this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_refreshed_from_source", [p.name || profileId, "nexon_launcher"])}`, "info");
                    this.fetchLauncherVersion();
                    return;
                } catch (impErr) {
                    e = `${e} (${impErr})`;
                }
            }
            this.setLauncherStatus(this.t("launcher_autologin_failed", [String(e)]), "error");
            this.log(`${this.t("log_tag_launcher")} ${this.t("launcher_autologin_failed", [String(e)])}`, "error");
        }
    }

    /** What the user typed in the editor, so re-opening it never blanks the fields. */
    private profileEditorTyped: { id: string; name: string; email: string; clientDir: string; autoLogin: boolean } | null = null;
    private profileEditorSaving = false;

    /** Open the profile editor: scrolled into view, name field focused, and the user's
     *  own typing preserved when they come back to the same profile. */
    private openProfileEditor(mode: "new" | "edit") {
        this.profileEditorMode = mode;
        const editor = document.getElementById("launcher-profile-editor") as HTMLElement;
        editor.classList.remove("hidden");
        const nameEl = document.getElementById("launcher-profile-name") as HTMLInputElement;
        const emailEl = document.getElementById("launcher-profile-email") as HTMLInputElement;
        const dirEl = document.getElementById("launcher-profile-client-dir") as HTMLInputElement;
        const autoEl = document.getElementById("launcher-profile-autologin") as HTMLInputElement;
        const typed = this.profileEditorTyped;
        if (mode === "new") {
            nameEl.value = "";
            emailEl.value = "";
            autoEl.checked = false;
            this.profileEditorTyped = null;
            const currentDir = (document.getElementById("launcher-client-dir") as HTMLInputElement)?.value?.trim() || "";
            dirEl.value = currentDir;
            if (!currentDir) {
                void this.resolveDefaultClientDir().then(d => {
                    if (d && !dirEl.value.trim()) dirEl.value = d;
                });
            }
        } else if (typed && typed.id === this.managedProfileId()) {
            // Back on the same profile: keep everything the user already typed.
            nameEl.value = typed.name;
            emailEl.value = typed.email;
            dirEl.value = typed.clientDir;
            autoEl.checked = typed.autoLogin;
        } else {
            const profile = this.launcherProfiles.find(p => p.id === this.managedProfileId());
            if (profile) {
                nameEl.value = profile.name || "";
                emailEl.value = profile.email || "";
                dirEl.value = profile.client_dir || "";
                autoEl.checked = !!profile.auto_login;
            }
            this.profileEditorTyped = null;
        }
        this.clearProfileEditorErrors();
        // The editor sits in the middle of a long settings page: bring it into view
        // instead of leaving the user looking at a "+" that appears to do nothing.
        requestAnimationFrame(() => {
            editor.scrollIntoView({ behavior: "smooth", block: "center" });
            nameEl.focus();
        });
    }

    /** Drop the "required field" outlines. */
    private clearProfileEditorErrors() {
        document.getElementById("launcher-profile-name")?.classList.remove("invalid");
        document.getElementById("launcher-profile-email")?.classList.remove("invalid");
    }

    /** Remember the typed fields so a later re-open restores them, and clear a field
     *  red outline as soon as the user types in it. */
    private setupProfileEditorFields() {
        const capture = () => {
            if (this.profileEditorMode !== "edit" || !this.managedProfileId()) return;
            this.profileEditorTyped = {
                id: this.managedProfileId(),
                name: (document.getElementById("launcher-profile-name") as HTMLInputElement).value,
                email: (document.getElementById("launcher-profile-email") as HTMLInputElement).value,
                clientDir: (document.getElementById("launcher-profile-client-dir") as HTMLInputElement).value,
                autoLogin: (document.getElementById("launcher-profile-autologin") as HTMLInputElement).checked,
            };
        };
        for (const fieldId of ["launcher-profile-name", "launcher-profile-email", "launcher-profile-client-dir"]) {
            document.getElementById(fieldId)?.addEventListener("input", (ev) => {
                (ev.target as HTMLElement | null)?.classList.remove("invalid");
                capture();
            });
        }
        document.getElementById("launcher-profile-autologin")?.addEventListener("change", capture);
    }
    private closeProfileEditor() {
        this.profileEditorMode = null;
        document.getElementById("launcher-profile-editor")?.classList.add("hidden");
    }

    private async saveProfileEditor() {
        // A double click must never create two profiles.
        if (this.profileEditorSaving) return;
        const nameEl = document.getElementById("launcher-profile-name") as HTMLInputElement;
        const emailEl = document.getElementById("launcher-profile-email") as HTMLInputElement;
        const dirEl = document.getElementById("launcher-profile-client-dir") as HTMLInputElement;
        const autoEl = document.getElementById("launcher-profile-autologin") as HTMLInputElement;
        const saveBtn = document.getElementById("btn-profile-save") as HTMLButtonElement | null;
        const name = nameEl.value.trim();
        let clientDir = dirEl.value.trim();
        const autoLogin = autoEl.checked;
        const id = this.profileEditorMode === "edit" ? this.managedProfileId() : null;
        // Servers live in the Server list now; an edited profile keeps what it stored.
        const prev = id ? this.launcherProfiles.find(p => p.id === id) : null;
        const useCustom = prev?.is_official === false;
        const loginIp = prev?.login_ip || null;
        const loginPort = prev?.login_port || null;
        const chatIp = prev?.chat_ip || null;
        const chatPort = prev?.chat_port || null;
        // A profile imported from the Nexon Launcher has no email by design; every
        // other profile needs one so two accounts can never look the same.
        const email = emailEl.value.trim() || (id ? (prev?.email || "") : "");

        this.clearProfileEditorErrors();
        const missing: string[] = [];
        if (!name) { nameEl.classList.add("invalid"); missing.push(this.t("launcher_profile_name_label")); }
        if (!prev?.is_launcher_imported && !email) { emailEl.classList.add("invalid"); missing.push(this.t("label_email")); }
        if (missing.length) {
            const msg = this.t("launcher_profile_fields_required", [missing.join(", ")]);
            this.setLauncherStatus(msg, "error");
            this.log(this.t("log_tag_launcher") + " " + msg, "error");
            if (nameEl.classList.contains("invalid")) nameEl.focus(); else emailEl.focus();
            return;
        }
        // The same name and email as a saved profile: that is a duplicate, not an edit.
        const dup = this.launcherProfiles.find(p => p.id !== id &&
            (p.name || "").trim().toLowerCase() === name.toLowerCase() &&
            (p.email || "").trim().toLowerCase() === email.toLowerCase());
        if (dup) {
            const msg = this.t("launcher_profile_duplicate", [dup.name]);
            this.setLauncherStatus(msg, "error");
            this.log(this.t("log_tag_launcher") + " " + msg, "error");
            nameEl.classList.add("invalid");
            nameEl.focus();
            return;
        }
        if (!clientDir) {
            clientDir = await this.resolveDefaultClientDir();
            dirEl.value = clientDir;
        }

        this.profileEditorSaving = true;
        const saveLabel = saveBtn?.textContent || "";
        if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = this.t("launcher_profile_saving"); }
        try {
            // The edited profile id is always passed: an edit updates it, never duplicates it.
            const newId = await invoke("launcher_save_profile", {
                id, name, email, clientDir, autoLogin,
                profileType: prev?.profile_type || "manual",
                importedFrom: prev?.imported_from || null,
                loginIp, loginPort, chatIp, chatPort,
                isOfficial: !useCustom,
            }) as string;
            // A new profile becomes the active one; editing keeps the active profile as-is.
            if (id === null) this.activeProfileId = newId;
            this.manageProfileId = newId;
            this.profileEditorTyped = null;
            (document.getElementById("launcher-client-dir") as HTMLInputElement).value = clientDir;
            // A brand-new profile forces the in-app Nexon login to sign out, so the
            // next login is for this account, not whoever was signed in before.
            if (id === null) { await invoke("clear_nexon_login").catch(() => {}); }
            this.closeProfileEditor();
            await this.loadProfiles();
            this.setLauncherStatus(this.t("launcher_profile_saved", [name]), "ok");
            this.log(this.t("log_tag_launcher") + " " + this.t("launcher_profile_saved", [name]), "info");
        } catch (e: any) {
            this.setLauncherStatus(this.t("features_save_failed", [String(e)]), "error");
            this.log(this.t("log_tag_launcher") + " " + this.t("log_launcher_profile_save_failed", [String(e)]), "error");
            // The editor stays open on failure so the values can be retried.
        } finally {
            this.profileEditorSaving = false;
            if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = saveLabel; }
        }
    }

    private async detectLauncherProfiles() {
        const statusEl = document.getElementById("profile-detect-status");
        const areaEl = document.getElementById("detected-profiles-area");
        const listEl = document.getElementById("detected-profiles-list");
        if (statusEl) statusEl.textContent = this.t("launcher_scanning");
        this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_scanning")}`, "info");
        try {
            const detected = await invoke("detect_launcher_profiles") as Array<{
                source: string; name: string; client_dir: string;
                login_ip: string; login_port: number;
                chat_ip: string; chat_port: number;
                is_official: boolean;
                profiles_path?: string;
            }>;
            if (!detected || detected.length === 0) {
                if (statusEl) statusEl.textContent = this.t("launcher_none_detected");
                if (areaEl) areaEl.style.display = "none";
                this.log(`${this.t("log_tag_launcher")} ${this.t("launcher_none_detected")}`, "warn");
                return;
            }
            if (statusEl) statusEl.textContent = this.t("launcher_found_n", [String(detected.length)]);
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_detected", [String(detected.length), detected.map(d => d.name).join(", ")])}`, "info");
            if (areaEl) areaEl.style.display = "block";
            if (listEl) {
                listEl.innerHTML = "";
                for (const d of detected) {
                    const row = document.createElement("div");
                    row.style.cssText = "display:flex;align-items:center;gap:8px;padding:4px 0;border-bottom:1px solid var(--border-glass)";
                    const badge = d.is_official ? this.t("launcher_badge_official_short") : d.source.toUpperCase();
                    const info = d.is_official
                        ? `${d.name}${d.client_dir ? " — " + d.client_dir : ""}`
                        : `${d.name}${d.login_ip ? " — " + d.login_ip + ":" + d.login_port : ""}`;
                    const alreadyImported = this.launcherProfiles.some(
                        p => (p.imported_from === d.source || p.profile_type === d.source) && p.name === d.name
                    );
                    row.innerHTML = `
                        <span style="font-size:10px;font-weight:700;padding:2px 6px;border-radius:3px;background:var(--accent-cyan);color:#000">${badge}</span>
                        <span style="flex:1;font-size:12px">${info}</span>
                        <button class="tab-btn" style="font-size:11px;padding:2px 8px" ${alreadyImported ? "disabled" : ""}>${alreadyImported ? this.t("launcher_imported_check") : this.t("launcher_import")}</button>
                    `;
                    const importBtn = row.querySelector("button")!;
                    const detected_copy = d;
                    importBtn.addEventListener("click", async () => {
                        try {
                            const newId = await invoke("launcher_save_profile", {
                                id: null,
                                name: detected_copy.name,
                                email: "",
                                clientDir: detected_copy.client_dir,
                                autoLogin: false,
                                profileType: detected_copy.source,
                                importedFrom: detected_copy.source,
                                loginIp: detected_copy.login_ip || null,
                                loginPort: detected_copy.login_port || null,
                                chatIp: detected_copy.chat_ip || null,
                                chatPort: detected_copy.chat_port || null,
                                isOfficial: detected_copy.is_official,
                            }) as string;
                            this.activeProfileId = newId;
                            await invoke("launcher_set_active_profile", { id: newId }).catch(() => {});
                            await this.loadProfiles();
                            importBtn.textContent = this.t("launcher_imported");
                            importBtn.disabled = true;
                            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_imported", [detected_copy.name])}`, "info");
                            if (detected_copy.source === "nexon_launcher" && !this.launcherSession && !this.restoreReloginDetail) {
                                await this.launcherImportSession();
                            }
                        } catch (e: any) {
                            importBtn.textContent = this.t("status_error");
                            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_import_failed", [String(e)])}`, "error");
                        }
                    });
                    listEl.appendChild(row);
                }
            }
        } catch (e: any) {
            if (statusEl) statusEl.textContent = this.t("launcher_detect_failed", [String(e)]);
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_detect_failed", [String(e)])}`, "error");
        }
    }

    /** Profile selected in the Settings > Launcher Profiles manager (the select box
     *  next to + / edit / reset / delete). Falls back to the active profile when the
     *  manager has no selection yet. */
    private managedProfileId(): string {
        return this.launcherProfiles.some(p => p.id === this.manageProfileId) ? this.manageProfileId : (this.activeProfileId || "");
    }


    private async deleteActiveProfile() {
        const targetId = this.managedProfileId();
        if (!targetId) return;
        const profile = this.launcherProfiles.find(p => p.id === targetId);
        if (!profile) return;
        if (!confirm(this.t("confirm_delete_profile", [profile.name]))) return;
        const profileName = profile.name;
        try {
            await invoke("launcher_delete_profile", { id: targetId });
            if (this.activeProfileId === targetId) this.activeProfileId = null;
            this.manageProfileId = "";
            await this.loadProfiles();
            this.setLauncherStatus(this.t("launcher_profile_deleted"), "idle");
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_profile_deleted", [profileName])}`, "info");
        } catch (e: any) {
            this.setLauncherStatus(this.t("launcher_delete_failed", [String(e)]), "error");
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_profile_delete_failed", [String(e)])}`, "error");
        }
    }

    /** Reset (repair) the profile selected in the Profiles manager in place: clears
     *  its stored session, account binding, launcher-import state and custom server
     *  fields while keeping its name, email, folder, auto-login and device tag, so it
     *  does not have to be deleted and re-added. */
    private async resetManagedProfile() {
        const targetId = this.managedProfileId();
        if (!targetId) return;
        const profile = this.launcherProfiles.find(p => p.id === targetId);
        if (!profile) return;
        if (!confirm(this.t("confirm_reset_profile", [profile.name]))) return;
        const profileName = profile.name;
        try {
            await invoke("launcher_reset_profile", { id: targetId });
            if (this.activeProfileId === targetId) {
                this.launcherSession = null;
                this.updateLauncherUI(false);
            }
            this.noAutologinToken.add(targetId);
            this.manageProfileId = targetId;
            await this.loadProfiles();
            this.setLauncherStatus(this.t("launcher_profile_reset"), "ok");
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_profile_reset", [profileName])}`, "info");
            await invoke("app_restart");
        } catch (e: any) {
            this.setLauncherStatus(this.t("launcher_reset_failed", [String(e)]), "error");
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_profile_reset_failed", [String(e)])}`, "error");
        }
    }

    /** Save a session on a profile, then follow the backend when the session turned out
     *  to belong to a different Nexon account: `profileId` is where it was really stored
     *  (an existing profile of that account, or a new one) so that becomes the active
     *  profile -- the next launch can never use the wrong account. One orange line names
     *  both profiles so the switch is impossible to miss. */
    private async adoptSessionOwner(previousId: string | null, saved: { profileId: string; switched: boolean; name: string } | null | undefined) {
        if (!saved?.profileId) return;
        if (saved.switched) {
            const previous = this.launcherProfiles.find(p => p.id === previousId)?.name || this.t("launcher_profile_unknown");
            const msg = this.t("log_account_switched", [previous, saved.name || saved.profileId]);
            this.log(`${this.t("log_tag_launcher")} ${msg}`, "warn");
        }
        this.activeProfileId = saved.profileId;
        try { await invoke("launcher_set_active_profile", { id: saved.profileId }); } catch { /* next save retries */ }
    }

    private async launcherDoLogin() {
        const active = this.activeProfile();
        if (active?.is_launcher_imported) {
            if (active.imported_from === "nexon_launcher") {
                // Re-import first (silent refresh from the Nexon Launcher's cookies),
                // but if that store is logged out or its session is dead, fall through
                // to the interactive Nexon login window instead of dead-ending: the
                // account-fingerprint guard in the backend keeps a different account
                // from overwriting this profile.
                const imported = await this.launcherImportSession().catch(() => false);
                if (imported) return;
            } else {
                const msg = this.t("launcher_imported_no_webview", [active.imported_from || active.profile_type || "launcher"]);
                this.setLauncherStatus(msg, "error");
                this.log(`${this.t("log_tag_launcher")} ${msg}`, "warn");
                return;
            }
        }
        // Nexon's own login page in a window (as Rua and the NXL launcher do): the direct
        // API login now always demands a CAPTCHA token (code 20048), so it is not offered.
        const btn = document.getElementById("btn-launcher-login") as HTMLButtonElement;
        btn.disabled = true;
        this.setLauncherStatus(this.t("launcher_logging_in"), "busy");

        try {
            this.setLauncherStatus(this.t("launcher_login_popup"), "busy");
            // The popup window is the sign-in: an isolated webview with its own cookie
            // store and completion poll, which closes itself once the session is captured.
            let result: any = null;
            let popupError: any = null;
            try {
                result = await invoke("nexon_login_webview", {
                    profileId: this.activeProfileId || null,
                    title: this.t("login_window_title"),
                    verifyTitle: this.t("login_window_verify"),
                    // Prefill the account's email so only the password is left to type.
                    email: active?.email || null,
                }) as any;
            } catch (e) {
                popupError = e;
            }
            if (!result) {
                const popupMsg = this.cleanErr(popupError ?? "");
                // Closing the window or letting it time out is the user's choice; say why
                // the window could not open otherwise, and let them try again.
                const userCancelled = /closed without logging in|Timed out waiting/i.test(popupMsg);
                if (!userCancelled) {
                    this.log(`${this.t("log_tag_launcher")} login window unavailable (${popupMsg})`, "warn");
                }
                throw popupError ?? new Error(popupMsg);
            }
            this.launcherSession = result.session;
            if (!this.activeProfileId) {
                const clientDir = await this.resolveDefaultClientDir();
                const newId = await invoke("launcher_save_profile", {
                    id: null,
                    name: "Nexon NA (Official)",
                    email: "",
                    clientDir,
                    autoLogin: true,
                    profileType: "manual",
                    importedFrom: null,
                    loginIp: null,
                    loginPort: null,
                    chatIp: null,
                    chatPort: null,
                    isOfficial: true,
                }) as string;
                this.activeProfileId = newId;
                await invoke("launcher_set_active_profile", { id: newId }).catch(() => {});
                const dirEl = document.getElementById("launcher-client-dir") as HTMLInputElement | null;
                if (dirEl && clientDir) dirEl.value = clientDir;
            }
            // Always keep the session on the selected profile (backend store; never localStorage).
            if (this.activeProfileId && result.session.session_token) {
                const previousId = this.activeProfileId;
                await invoke("launcher_set_active_profile", { id: previousId }).catch(() => {});
                const saved = await invoke("launcher_save_profile_session", {
                    id: previousId,
                    session: result.session,
                    expiresIn: this.sessionSecs(result.expiresIn, 28800),
                    fresh: true,
                    source: "webview",
                }).catch((e) => {
                    this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_save_session_failed", [String(e)])}`, "warn");
                    return null;
                }) as { profileId: string; switched: boolean; name: string } | null;
                await this.adoptSessionOwner(previousId, saved);
                await this.loadProfiles();
            }
            this.updateLauncherUI(true);
            this.setLauncherStatus(this.t("launcher_status_ok"), "ok");
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_logged_in_as", [this.activeProfileName() || "?"])}`, "info");
            this.fetchLauncherVersion();
        } catch (e: any) {
            this.setLauncherStatus(this.t("launcher_login_failed", [String(e)]), "error");
            // During the automatic re-login the single red line comes from noteReloginFailure().
            this.log(`${this.t("log_tag_launcher")} ${this.t("launcher_login_failed", [String(e)])}`, this.reloginQuiet ? "warn" : "error");
        } finally {
            btn.disabled = false;
        }
    }

    private launcherDoLogout() {
        this.launcherSession = null;
        try { localStorage.removeItem(this.LAUNCHER_SESSION_KEY); } catch {}
        this.updateLauncherUI(false);
        this.setLauncherStatus(this.t("launcher_status_idle"), "idle");
        this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_logged_out")}`, "info");
        (document.getElementById("launcher-version-value") as HTMLElement).textContent = "—";
        (document.getElementById("launcher-maintenance-value") as HTMLElement).textContent = "—";
    }

    private async launcherImportSession(): Promise<boolean> {
        const btn = (document.getElementById("btn-launcher-import-session") || document.getElementById("btn-launcher-login")) as HTMLButtonElement | null;
        if (btn) btn.disabled = true;
        this.setLauncherStatus(this.t("launcher_importing_session"), "busy");
        try {
            const result = await invoke("launcher_import_session", { profileId: this.activeProfileId || null }) as { session: any; expiresIn?: number };
            await this.adoptImportedSession(result.session, result.expiresIn);
            this.setLauncherStatus(this.t("launcher_session_imported"), "ok");
            this.log(`${this.t("log_tag_launcher")} ${this.t("launcher_session_imported")}`, "info");
            this.fetchLauncherVersion();
            return true;
        } catch (e) {
            const err = this.cleanErr(e);
            this.setLauncherStatus(this.t("launcher_import_failed", [err]), "error");
            // During the automatic re-login the single red line comes from noteReloginFailure().
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_session_import_failed", [err])}`, this.reloginQuiet ? "warn" : "error");
            this.offerOpenNexonLauncher(err);
            return false;
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    /** Errors that mean the official Nexon Launcher is closed or busy: the one thing
     *  that actually fixes them is starting it, so offer that right there. */
    private isNexonLauncherError(text: string): boolean {
        return /nexon launcher|sdk pipe|pipe is already in use|launcher is not running/i.test(text);
    }

    /** Show the "Open Nexon Launcher" button (or hide it when it is not relevant). */
    private offerOpenNexonLauncher(errText: string) {
        if (!this.isNexonLauncherError(errText)) return;
        document.getElementById("btn-launcher-open-nexon")?.classList.remove("hidden");
        this.log(`${this.t("log_tag_launcher")} ${this.t("log_open_nexon_launcher_hint")}`, "warn");
    }

    /** "Open it for me": start the official launcher so the user can sign in there,
     *  then pull the session it writes with the normal import path. */
    /** Run the Cleanup leftovers action (SDK pipes, stale helpers, stale login folders/temp
     *  files). Shared by the Settings button and the automatic 401 cleanup + retry. */
    private async runCleanupLeftovers(clientDir?: string | null): Promise<{
        pipe?: string; kept?: boolean; stopped?: number; killed?: string[]; webviews?: number; profiles?: number; companionTemp?: number;
    } | null> {
        try {
            const res = await invoke("cleanup_leftovers", {
                clientDir: clientDir || (document.getElementById("launcher-client-dir") as HTMLInputElement)?.value?.trim() || this.config.patcher_game_path || null,
            }) as {
                pipe?: string; kept?: boolean; stopped?: number; killed?: string[]; webviews?: number; profiles?: number; companionTemp?: number;
            } | null;
            const killed = res?.killed?.length ?? 0;
            const webviews = res?.webviews ?? 0;
            const profiles = res?.profiles ?? 0;
            let msg = this.t("launcher_cleanup_done", [String(killed), String(webviews), String(profiles)]);
            if (res?.kept) msg += " — " + this.t("launcher_cleanup_kept");
            this.log(`${this.t("log_tag_launcher")} ${msg} ${res?.pipe ?? ""}`, "info");
            return res;
        } catch (e) {
            this.log(`${this.t("log_tag_launcher")} ${this.t("launcher_cleanup_failed", [this.cleanErr(e)])}`, "warn");
            return null;
        }
    }

    /** "Clean up leftover pipes..." in Settings. */
    private async releaseNexonPipes() {
        const btn = document.getElementById("btn-launcher-release-pipes") as HTMLButtonElement | null;
        if (btn) btn.disabled = true;
        try {
            const res = await this.runCleanupLeftovers(null);
            if (res) {
                const killed = res.killed?.length ?? 0;
                let msg = this.t("launcher_cleanup_done", [String(killed), String(res.webviews ?? 0), String(res.profiles ?? 0)]);
                if (res.kept) msg += " — " + this.t("launcher_cleanup_kept");
                this.setLauncherStatus(msg, "ok");
            } else {
                this.setLauncherStatus(this.t("launcher_cleanup_failed", [this.t("launcher_session_expired")]), "error");
            }
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    private async openNexonLauncher() {
        const btn = document.getElementById("btn-launcher-open-nexon") as HTMLButtonElement | null;
        if (btn) btn.disabled = true;
        try {
            await invoke("nexon_launcher_open");
            this.setLauncherStatus(this.t("launcher_nexon_launcher_opened"), "busy");
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_nexon_launcher_opened")}`, "info");
        } catch (e) {
            const msg = this.t("launcher_nexon_launcher_open_failed", [this.cleanErr(e)]);
            this.setLauncherStatus(msg, "error");
            this.log(`${this.t("log_tag_launcher")} ${msg}`, "error");
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    /** A launcher-tab error is already in the console: let the big red box fade out
     *  instead of sitting there until the next launch. */
    private launcherResultFadeTimer: number | undefined;
    /** Bumped whenever the box is re-used so an older fade cannot hide a newer message. */
    private launcherResultFadeToken = 0;
    private fadeLauncherResult(el: HTMLElement | null) {
        if (!el) return;
        this.cancelLauncherResultFade();
        const token = ++this.launcherResultFadeToken;
        this.launcherResultFadeTimer = window.setTimeout(() => {
            this.launcherResultFadeTimer = undefined;
            if (token !== this.launcherResultFadeToken) return;
            el.classList.add("fading");
            window.setTimeout(() => {
                if (token !== this.launcherResultFadeToken) return;
                el.classList.remove("fading");
                el.classList.add("hidden");
            }, 700);
        }, 5000);
    }

    /** A new launch result replaces the old one: stop any pending fade (outer or inner). */
    private cancelLauncherResultFade() {
        this.launcherResultFadeToken++;
        if (this.launcherResultFadeTimer === undefined) return;
        window.clearTimeout(this.launcherResultFadeTimer);
        this.launcherResultFadeTimer = undefined;
    }

    private switchToLauncherTab() {
        document.querySelector('.nav-item[data-tab="launcher"]')?.dispatchEvent(new Event('click'));
    }

    private async resolveDefaultClientDir(): Promise<string> {
        const inputDir = (document.getElementById("launcher-client-dir") as HTMLInputElement | null)?.value?.trim();
        if (inputDir) return inputDir;
        try {
            const detected = await invoke("detect_launcher_profiles") as Array<{ source: string; client_dir: string }>;
            const nexonDir = detected?.find(d => d.source === "nexon_launcher" && d.client_dir)?.client_dir?.trim();
            if (nexonDir) return nexonDir;
        } catch {}
        try {
            const info = await invoke("get_mabi_version_local") as { client_dir?: string } | null;
            if (info?.client_dir?.trim()) return info.client_dir.trim();
        } catch {}
        const cfgPath = (this.config.patcher_game_path || "").trim();
        if (cfgPath) return cfgPath;
        try {
            const fallback = await invoke("get_default_client_dir") as string;
            if (fallback?.trim()) return fallback.trim();
        } catch {}
        return ".";
    }

    /** Use an imported session: ensure an imported profile + client_dir exist, save the session, and reload profiles. */
    private async adoptImportedSession(session: any, expiresIn?: number) {
        this.launcherSession = session;
        let target = this.activeProfileId
            ? this.launcherProfiles.find(p => p.id === this.activeProfileId && p.is_official !== false)
            : null;
        if (!target) {
            target = this.launcherProfiles.find(p => p.imported_from === "nexon_launcher" && p.is_official !== false) ?? null;
        }
        if (!target) {
            const clientDir = await this.resolveDefaultClientDir();
            const newId = await invoke("launcher_save_profile", {
                id: null,
                name: "Nexon NA (Official)",
                email: "",
                clientDir,
                autoLogin: false,
                profileType: "nexon_launcher",
                importedFrom: "nexon_launcher",
                loginIp: "208.85.109.35",
                loginPort: 11000,
                chatIp: "208.85.109.37",
                chatPort: 8002,
                isOfficial: true,
            }) as string;
            this.activeProfileId = newId;
            await invoke("launcher_set_active_profile", { id: newId }).catch(() => {});
            const dirEl = document.getElementById("launcher-client-dir") as HTMLInputElement | null;
            if (dirEl && clientDir) dirEl.value = clientDir;
        } else {
            this.activeProfileId = target.id;
            if (!target.client_dir) {
                const clientDir = await this.resolveDefaultClientDir();
                if (clientDir) {
                    await invoke("launcher_save_profile", {
                        id: target.id,
                        name: target.name,
                        email: target.email || "",
                        clientDir,
                        autoLogin: !!target.auto_login,
                        profileType: target.profile_type || "nexon_launcher",
                        importedFrom: target.imported_from || "nexon_launcher",
                        loginIp: target.login_ip || null,
                        loginPort: target.login_port || null,
                        chatIp: target.chat_ip || null,
                        chatPort: target.chat_port || null,
                        isOfficial: target.is_official !== false,
                    }).catch(() => {});
                    const dirEl = document.getElementById("launcher-client-dir") as HTMLInputElement | null;
                    if (dirEl) dirEl.value = clientDir;
                }
            }
        }
        if (this.activeProfileId && session?.session_token) {
            const previousId = this.activeProfileId;
            const saved = await invoke("launcher_save_profile_session", { id: previousId, session, expiresIn: this.sessionSecs(expiresIn, 86400), fresh: true })
                .catch((e) => {
                    this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_save_to_profile_failed", [String(e)])}`, "warn");
                    return null;
                }) as { profileId: string; switched: boolean; name: string } | null;
            await this.adoptSessionOwner(previousId, saved);
            await this.loadProfiles();
        }
        this.updateLauncherUI(true);
    }

    /** Backend marker on errors meaning the Nexon session expired and could not be refreshed. */
    private static readonly RELOGIN_MARKER = "[RELOGIN]";

    /** True when an error from launch/patch/update-check means "log in again": the backend's
     *  marker, or an explicit HTTP 401. */
    private isReloginError(e: unknown): boolean {
        const s = String(e ?? "");
        // Nexon refused the session during maintenance: it is kept, no new login.
        if (s.includes(App.MAINTENANCE_MARKER)) return false;
        if (s.includes(App.RELOGIN_MARKER)) return true;
        return /\b(?:HTTP|status(?: code)?)\s*:?\s*401\b|\(401\)|\b401 Unauthorized\b/i.test(s);
    }

    /** A command error carrying a session the backend refreshed before failing
     *  (`{ message, session }`): keep that session and return the message. */
    private errWithSession(e: any): any {
        if (e && typeof e === "object" && typeof e.message === "string" && e.session) {
            this.keepRefreshedSession(e.session);
            return e.message;
        }
        return e;
    }

    /** Backend marker on errors meaning Nexon refused the session during maintenance. */
    private static readonly MAINTENANCE_MARKER = "[MAINTENANCE]";

    /** Error text without the backend's re-login / maintenance markers. */
    private cleanErr(e: unknown): string {
        return String(e ?? "").split(App.RELOGIN_MARKER).join("").split(App.MAINTENANCE_MARKER).join("").trim();
    }

    private suppressReloginPrompt = false;
    /** Client PID from the last successful launch (for the ready-flag handshake). */
    private lastLaunchedPid = 0;
    private lastLaunchedClientDir = "";
    /** One automatic re-login attempt at a time, per profile. */
    private reloginAttempt: Record<string, boolean> = {};
    /** The single red "could not log in again" line is not repeated for this long. */
    private reloginNoticeAt: Record<string, number> = {};
    private static readonly RELOGIN_NOTICE_MS = 10 * 60 * 1000;
    /** Set while the automatic re-login runs: the commands it calls drop their own
     *  error lines to `warn` so the failure is reported exactly once, in red, by
     *  noteReloginFailure(). */
    private reloginQuiet = false;

    /** Called when Nexon refused the stored session (401) or could not refresh it.
     *  With a stored session, a 401 is usually a stale helper/pipe left over from an
     *  earlier client: clear leftover pipes/programs once, then re-check the stored
     *  session. If that restores it, return true so the caller can retry once.
     *  If it still fails, do NOT log out or open the login window: the user decides
     *  whether to press Log in with Nexon or clear the login cache in Settings. */
    private async promptRelogin(detail?: string): Promise<boolean> {
        const pid = this.activeProfileId || "__default__";
        const reason = this.cleanErr(detail ?? "") || this.t("launcher_session_expired");
        if (this.reloginAttempt[pid]) return false;    // already trying: never loop
        const active = this.activeProfile();
        if (active && active.is_official === false) return false;   // private server: no Nexon login
        const hasStoredSession = !!(active?.has_session || active?.is_launcher_imported || this.launcherSession);
        this.reloginAttempt[pid] = true;
        this.reloginQuiet = true;
        try {
            if (hasStoredSession) {
                this.setLauncherStatus(this.t("launcher_session_expired"), "error");
                this.log(`${this.t("log_tag_launcher")} ${this.t("log_relogin_cleanup_attempt")}`, "info");
                await this.runCleanupLeftovers(active?.client_dir || this.config.patcher_game_path || null);
                // Re-check the stored session after the cleanup; the backend saves any refresh.
                if (active && await this.restoreProfileSession(active)) {
                    this.setLauncherStatus(this.t("launcher_status_ok"), "ok");
                    return true;
                }
            }
            // Cleanup did not restore the session: leave the next step to the user.
            if (!this.suppressReloginPrompt) this.switchToLauncherTab();
            this.noteReloginFailure(pid, this.t("launcher_relogin_manual_needed", [reason]));
            return false;
        } catch (e) {
            this.noteReloginFailure(pid, this.t("launcher_relogin_manual_needed", [reason + " (" + this.cleanErr(e) + ")"]));
            return false;
        } finally {
            this.reloginQuiet = false;
            this.reloginAttempt[pid] = false;
        }
    }

    /** The one red console line for a failed automatic re-login, deduped per
     *  profile+message so a retry-happy caller cannot spam it. */
    private noteReloginFailure(pid: string, message: string) {
        const key = pid + "|" + message;
        const now = Date.now();
        if (now - (this.reloginNoticeAt[key] ?? 0) < App.RELOGIN_NOTICE_MS) return;
        this.reloginNoticeAt[key] = now;
        this.setLauncherStatus(message, "error");
        this.log(`${this.t("log_tag_launcher")} ${message}`, "error");
    }

    private async launcherDoLaunch(retriedAfterRelogin = false, launchAll = false): Promise<void> {
        const isCustomServer = !this.activeProfileIsOfficial;
        if (!isCustomServer && !this.launcherSession) {
            this.setLauncherStatus(this.t("launcher_login_first"), "error");
            return;
        }
        if (!isCustomServer) {
            const active = this.launcherProfiles.find(p => p.id === this.activeProfileId);
            if (this.profileSessionExpired(active) && !(await this.restoreProfileSession(active))) {
                // Past its expiry and Nexon would not renew it: clear leftovers and retry
                // the stored session once, then carry this launch on if that signed us back in.
                if (retriedAfterRelogin) {
                    this.noteReloginFailure(this.activeProfileId || "__default__", this.t("launcher_relogin_manual_needed", [this.restoreReloginDetail ?? this.t("launcher_session_expired")]));
                    return;
                }
                if (!(await this.promptRelogin(this.restoreReloginDetail ?? undefined))) return;
                return this.launcherDoLaunch(true, launchAll);
            }
        }
        let clientDir = (document.getElementById("launcher-client-dir") as HTMLInputElement).value.trim();
        if (!clientDir) {
            clientDir = await this.resolveDefaultClientDir();
            (document.getElementById("launcher-client-dir") as HTMLInputElement).value = clientDir;
        }

        // No admin check here: from a normal (non-elevated) mabi-patcher, Client.exe
        // starts through ShellExecuteEx with --mabi-map and the ticket hand-off works.

        const btn = document.getElementById("btn-launcher-launch") as HTMLButtonElement;
        btn.disabled = true;
        this.setLauncherStatus(this.t("launcher_launching"), "busy");

        await this.loadSharedConfig();
        const preLaunchCmd = this.sharedConfig.hooks.before_launch?.trim() || "";
        const postLaunchCmd = this.sharedConfig.hooks.after_launch?.trim() || "";
        const launchCmdOverride = (document.getElementById("launch-cmd-override") as HTMLTextAreaElement)?.value?.trim() || "";
        const useNexonLauncher = (document.getElementById("launch-use-nexon-launcher") as HTMLInputElement)?.checked ?? false;
        // Companion slot: the profile's 1-based position in the list, so its overlay picks the
        // same window slot/cascade position in single launches and Launch All.
        const profileSlot = (this.launcherProfiles || []).findIndex((p) => p.id === this.activeProfileId);
        const slotIndex = profileSlot >= 0 ? Math.min(profileSlot + 1, 16) : 1;
        // Launch All context: lets a mod's integration auto-tile the clients into quadrants.
        // this.lastLaunchedPid = 0;

        this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_launching_from", [clientDir])}${isCustomServer ? " " + this.t("log_launcher_custom_server_suffix", [this.activeProfileLoginIp]) : ""}`, "info");
        if (preLaunchCmd) this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_pre_launch", [preLaunchCmd])}`, "info");

        try {
            const r = await invoke("launcher_launch", {
                session: this.launcherSession || null,
                clientDir,
                // Don't pass loginIp for official Nexon servers — use OAuth passport flow instead
                loginIp: (this.activeProfileIsOfficial ? null : this.activeProfileLoginIp) || null,
                loginPort: (this.activeProfileIsOfficial ? null : this.activeProfileLoginPort) || null,
                preLaunchCmd: preLaunchCmd || null,
                postLaunchCmd: postLaunchCmd || null,
                launchCmdOverride: launchCmdOverride || null,
                useNexonLauncher,
                profileId: this.activeProfileId || null,
                profileName: this.activeProfileName() || null,
                slotIndex,
                launchAll,
            }) as any;
            if (r.relogin_required) {
                btn.disabled = false;
                const reason = this.cleanErr(r.error ?? "") || this.t("launcher_session_expired");
                if (retriedAfterRelogin) {
                    this.noteReloginFailure(this.activeProfileId || "__default__", this.t("launcher_relogin_manual_needed", [reason]));
                    return;
                }
                if (await this.promptRelogin(reason)) return this.launcherDoLaunch(true, launchAll);
                return;
            }
            this.lastLaunchedPid = Number(r.pid) || 0;
            this.lastLaunchedClientDir = clientDir;
            if (r.session) {
                // The launch may have refreshed an expired AToken (401 → autologin) — keep it
                // (and persist the renewed NxLSession expiry on the active profile).
                if (r.sessionExpiresIn && !r.session.refreshed_expires_in) r.session.refreshed_expires_in = r.sessionExpiresIn;
                this.keepRefreshedSession(r.session);
            }
            const pname = this.activeProfileName();
            const profileSuffix = pname ? ` [${pname}]` : "";
            const result = document.getElementById("launcher-launch-result")!;
            result.textContent = this.t("launcher_launched_exe", [String(r.executable), String(r.argumentCount)]) + profileSuffix + (r.patchAvailable ? " — " + this.t("launcher_update_available_suffix") : "");
            this.cancelLauncherResultFade();
            result.className = "launcher-launch-result success";
            result.classList.remove("hidden");
            this.setLauncherStatus(this.t("launcher_launched"), "ok");
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_launched", [String(r.executable), String(r.argumentCount)])}${profileSuffix}`, "info");
            if (postLaunchCmd) this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_post_launch", [postLaunchCmd])}`, "info");
            if (this.config.launcher_minimize_on_launch) invoke("hide_to_tray").catch(() => {});
        } catch (e: any) {
            e = this.errWithSession(e);
            // Any failed token refresh means the stored session is dead: offer a fresh login.
            if (this.isReloginError(e)) {
                btn.disabled = false;
                const reason = this.cleanErr(e);
                if (retriedAfterRelogin) {
                    this.noteReloginFailure(this.activeProfileId || "__default__", this.t("launcher_relogin_manual_needed", [reason]));
                    return;
                }
                if (await this.promptRelogin(reason)) return this.launcherDoLaunch(true, launchAll);
                return;
            }
            const err = this.cleanErr(e);
            if (err.includes("Client.exe not found")) {
                const createHere = await ask(
                    this.t("launcher_create_folder_confirm", [clientDir]),
                    { title: this.t("launcher_create_folder_title"), kind: "warning" }
                );
                if (createHere) {
                    this.config.patcher_game_path = clientDir;
                    const patchPathEl = document.getElementById("patcher-game-path") as HTMLInputElement | null;
                    if (patchPathEl) patchPathEl.value = clientDir;
                    document.querySelector('.nav-item[data-tab="patcher"]')?.dispatchEvent(new Event('click'));
                    void this.runPatcher(clientDir, false);
                    return;
                }
            }
            const result = document.getElementById("launcher-launch-result")!;
            result.textContent = this.t("launcher_launch_failed", [err]);
            result.className = "launcher-launch-result error";
            result.classList.remove("hidden");
            // The console keeps the message; the red box fades after a few seconds.
            this.fadeLauncherResult(result);
            this.offerOpenNexonLauncher(err);
            this.setLauncherStatus(this.t("launcher_launch_error", [err]), "error");
            this.log(`${this.t("log_tag_launcher")} ${this.t("launcher_launch_failed", [err])}`, "error");
        } finally {
            btn.disabled = false;
        }
    }

    private async launcherDoLaunchAll() {
        const list = [...(this.launcherProfiles || [])];
        if (!list.length) {
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_no_profiles")}`, "warn");
            return;
        }
        if (!(await this.modsSupportMulticlient())) {
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_launch_all_unavailable")}`, "warn");
            return;
        }
        const allBtn = document.getElementById("btn-launcher-launch-all") as HTMLButtonElement | null;
        if (allBtn) allBtn.disabled = true;
        const prevId = this.activeProfileId;
        try {
            let launched = 0;
            // Suppress the automatic re-login dialogs for the WHOLE batch, not just the
            // profile selection: a launch itself can hit relogin_required, and opening the
            // login tab in the middle of "Launch All" would hijack the window.
            this.suppressReloginPrompt = true;
            for (let i = 0; i < list.length; i++) {
                const p = list[i];
                await this.selectProfile(p.id);
                if (this.activeProfileIsOfficial && !this.launcherSession) {
                    this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_skip_not_logged_in", [p.name])}`, "warn");
                    continue;
                }
                // let windowsBefore = 0;
                // try { windowsBefore = await invoke("launcher_client_windows") as number; } catch {}
                this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_launching_profile", [String(i + 1), String(list.length), p.name])}`, "info");
                await this.launcherDoLaunch(false, true);
                launched++;
                // Delay between clients: wait for this client's companion ready flag
                // (BlackCipher mapped + overlay injected, written by the companion after both)
                // and then let the NGS splash/BC settle before starting the next profile.
                // Starting profile 2 while profile 1 is still initialising makes both
                // clients race the same BC/NGS session.
                if (i < list.length - 1 && this.lastLaunchedPid) {
                    this.log(`${this.t("log_tag_launcher")} Waiting for client ${this.lastLaunchedPid} to be ready before launching the next profile...`, "info");
                    try {
                        await invoke("monitor_wait_ready", {
                            pid: this.lastLaunchedPid,
                            timeoutSecs: 90,
                            hookCmd: null,
                            clientDir: this.lastLaunchedClientDir || null,
                        });
                    } catch (e) { /* fall through to the settle delay */ }
                    await new Promise((res) => setTimeout(res, 12000));
                }
            }
            if (prevId) {
                await this.selectProfile(prevId);
            }
        } finally {
            this.suppressReloginPrompt = false;
            if (allBtn) allBtn.disabled = false;
        }
    }

    private async fetchLauncherVersion() {
        if (!this.launcherSession) return;

        // Version check: CDN first, fall back to local patchdata
        let verStr = "—";
        try {
            const res = await invoke("launcher_get_version", { session: this.launcherSession }) as { version: number; session?: any };
            this.keepRefreshedSession(res.session);
            if (res.version > 0) verStr = String(res.version);
        } catch {}
        // The CDN answer often has no version number: use the patch manifest's.
        if (verStr === "—") {
            try {
                const gp = (this.config as any)?.patcher_game_path;
                if (gp) {
                    const pv = await invoke("check_patch_version", { gamePath: gp, session: this.launcherSession }) as any;
                    this.keepRefreshedSession(pv.session);
                    const ver = (pv.remote_version ?? pv.local_version) as number | null;
                    if (ver && ver > 0) verStr = String(ver);
                }
            } catch {}
        }
        (document.getElementById("launcher-version-value") as HTMLElement).textContent = verStr;
        this.log(`${this.t("log_tag_launcher")} ${this.t("launcher_version_label")} ${verStr}`, "info");

        // Maintenance check is independent of version check
        try {
            const maint = await invoke("launcher_check_maintenance", { session: this.launcherSession }) as { active: boolean; end: number };
            const maintText = this.showMaintenance(maint.active, maint.end);
            this.log(`${this.t("log_tag_launcher")} ${this.t("launcher_maintenance_label")} ${maintText}`, "info");
        } catch (e) {
            this.log(`${this.t("log_tag_launcher")} ${this.t("log_launcher_maint_failed", [String(e)])}`, "warn");
        }
    }

    private updateLauncherUI(loggedIn: boolean) {
        // A private server needs no Nexon sign-in: applyServerToUI owns the status line then.
        if (!this.activeProfileIsOfficial) return;
        document.getElementById("launcher-login-card")?.classList.toggle("hidden", loggedIn);
        document.getElementById("launcher-session-card")?.classList.toggle("hidden", !loggedIn);
        const dot = document.getElementById("launcher-status-dot");
        if (dot) dot.style.background = loggedIn ? "var(--green, #4ade80)" : "var(--yellow, #facc15)";
        const statusText = document.getElementById("launcher-status-text");
        if (statusText && !loggedIn) statusText.textContent = this.t("launcher_status_idle");
        if (statusText && loggedIn) statusText.textContent = this.t("launcher_status_ok");
        this.syncLauncherLoginButton();
    }

    private setLauncherStatus(msg: string, type: "ok" | "error" | "busy" | "idle") {
        const el = document.getElementById("launcher-status-text");
        if (el) el.textContent = msg;
        const dot = document.getElementById("launcher-status-dot");
        if (dot) {
            const colours: Record<string, string> = { ok: "#4ade80", error: "#f87171", busy: "#facc15", idle: "#6b7280" };
            dot.style.background = colours[type] ?? colours.idle;
        }
    }

    /** Recent Activity survives restarts: the last ACTIVITY_MAX entries are kept here. */
    private static readonly ACTIVITY_KEY = "mabi-patcher.activity";
    private static readonly ACTIVITY_MAX = 30;

    private savedActivity(): { at: number; text: string }[] {
        try {
            const v = JSON.parse(localStorage.getItem(App.ACTIVITY_KEY) || "[]");
            return Array.isArray(v) ? v.filter(e => e && typeof e.text === "string" && typeof e.at === "number") : [];
        } catch { return []; }
    }

    /** Adds one row to the top of Recent Activity; earlier days show their date. */
    private renderActivity(at: number, message: string) {
        const list = document.getElementById("activity-list");
        if (!list) return;
        list.querySelector(".no-activity")?.remove();
        const item = document.createElement("div");
        item.className = "activity-item";
        const d = new Date(at);
        const time = d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString() : d.toLocaleString();
        // Messages carry paths and server errors: build them as text.
        item.append(elText("span", "activity-time", time), " ", elText("span", "activity-text", message));
        list.prepend(item);
        while (list.children.length > App.ACTIVITY_MAX) list.lastElementChild?.remove();
    }

    private addActivity(message: string) {
        const at = Date.now();
        const saved = [{ at, text: message }, ...this.savedActivity()].slice(0, App.ACTIVITY_MAX);
        try { localStorage.setItem(App.ACTIVITY_KEY, JSON.stringify(saved)); } catch { /* storage unavailable */ }
        this.renderActivity(at, message);
    }

    /** Shows the activity saved by earlier runs, oldest first so the newest ends on top. */
    private restoreActivity() {
        for (const e of this.savedActivity().reverse()) this.renderActivity(e.at, e.text);
    }

    private setupNavigation() {
        document.querySelectorAll(".nav-item").forEach(item => {
            item.addEventListener("click", () => {
                const tab = item.getAttribute("data-tab");
                if (!tab) return;

                document.querySelectorAll(".nav-item").forEach(i => i.classList.remove("active"));
                item.classList.add("active");

                document.querySelectorAll(".tab-content").forEach(c => c.classList.remove("active"));
                document.getElementById(tab)?.classList.add("active");
                // The Browser tab's page is a native webview drawn over the window:
                // it must be hidden by hand when another tab shows.
                if (tab === "browser") this.showBrowserTab();
                else this.hideBrowserTab();
                if (tab === "mods") this.logModParseErrors();
            });
        });

        // Settings sub-tab switching
        document.querySelectorAll(".settings-stab").forEach(btn => {
            btn.addEventListener("click", () => {
                document.querySelectorAll(".settings-stab").forEach(b => b.classList.remove("active"));
                document.querySelectorAll(".settings-stab-content").forEach(c => c.classList.remove("active"));
                btn.classList.add("active");
                const stab = btn.getAttribute("data-stab");
                if (stab) document.getElementById("stab-" + stab)?.classList.add("active");
            });
        });

        const sidebar = document.querySelector(".sidebar") as HTMLElement | null;
        const sidebarBtn = document.getElementById("sidebar-toggle");
        const setCollapsed = (on: boolean) => {
            sidebar?.classList.toggle("collapsed", on);
            if (sidebarBtn) sidebarBtn.textContent = on ? "▶" : "◀";
        };
        if (this.layoutGet("sidebar-collapsed") === true) setCollapsed(true);
        sidebarBtn?.addEventListener("click", () => {
            const on = !sidebar?.classList.contains("collapsed");
            setCollapsed(on);
            this.layoutSet("sidebar-collapsed", on);
        });
    }

    // ── Browser tab ─────────────────────────────────────────────────────────

    /** #browser-view in physical pixels (CSS px × devicePixelRatio, page zoom included). */
    private browserRect() {
        const el = document.getElementById("browser-view");
        if (!el) return null;
        const r = el.getBoundingClientRect(), k = window.devicePixelRatio || 1;
        return { x: r.left * k, y: r.top * k, width: r.width * k, height: r.height * k };
    }

    private isBrowserTabActive() {
        return document.getElementById("browser")?.classList.contains("active") ?? false;
    }

    /** A blank New Tab page (about:blank/data:) has no address and is labelled "New tab". */
    private browserUrlIsBlank(url: string | undefined | null): boolean {
        return !url || url === "about:blank" || url.startsWith("data:");
    }

    private async showBrowserTab(url?: string) {
        if (!isTauri()) return;
        // The Scripts panel covers the page area; the webview stays hidden until it closes.
        if (this.scriptsOpen) return;
        // Layout settles after the tab becomes display:flex.
        await new Promise(r => requestAnimationFrame(() => r(null)));
        const rect = this.browserRect();
        if (!rect || !this.isBrowserTabActive()) return;
        try {
            await invoke("browser_show", { url: url ?? (this.browserOpened ? null : SITE_HOME), ...rect });
            this.browserOpened = true;
            const ph = document.getElementById("browser-placeholder");
            if (ph) ph.style.display = "none";
        } catch (e) {
            this.log(this.t("log_browser_failed", [String(e)]), "error");
            return;
        }
        this.pushBrowserTheme();
        if (this.browserPoll === undefined) this.browserPoll = window.setInterval(() => this.pollBrowser(), 1000);
        this.pollBrowser();
    }

    private hideBrowserTab() {
        if (this.browserPoll !== undefined) { clearInterval(this.browserPoll); this.browserPoll = undefined; }
        if (this.browserOpened) invoke("browser_hide").catch(() => {});
    }

    /** Switch to the Browser tab and open `url` there. */
    private openInBrowserTab(url: string) {
        const btn = document.querySelector('.nav-item[data-tab="browser"]') as HTMLElement | null;
        if (!this.isBrowserTabActive()) {
            btn?.dispatchEvent(new Event("click"));
            // showBrowserTab from the click opens the home page first; navigate after.
            setTimeout(() => this.browserGo(url), 50);
        } else {
            this.browserGo(url);
        }
    }

    private async browserGo(url: string) {
        if (!this.browserOpened) { await this.showBrowserTab(url); return; }
        try {
            const shown = await invoke("browser_navigate", { url }) as string;
            const addr = document.getElementById("browser-address") as HTMLInputElement | null;
            if (addr) addr.value = shown;
        } catch (e) {
            this.log(this.t("log_browser_failed", [String(e)]), "error");
        }
    }

    /** Address bar follows the page (single-page sites change it via pushState). */
    private async pollBrowser() {
        if (!this.browserOpened) return;
        try {
            const s = await invoke("browser_state") as { url: string; title: string } | null;
            const addr = document.getElementById("browser-address") as HTMLInputElement | null;
            if (s && addr && document.activeElement !== addr && addr.value !== s.url) {
                // The site's login/logout pages are single-page routes (no load event):
                // leaving one is when the session cookie may have changed.
                if (/\/mabipatcher\/(login|account|logout)/.test(addr.value) && Date.now() - this.lastSiteCheck > 3000) {
                    this.lastSiteCheck = Date.now();
                    this.refreshSiteAccount();
                }
                addr.value = this.browserUrlIsBlank(s.url) ? "" : s.url;
            }
        } catch { /* webview closing */ }
    }

    private setupBrowser() {
        if (!isTauri()) return;
        const act = (a: string) => invoke("browser_action", { action: a }).catch(e => this.log(this.t("log_browser_failed", [String(e)]), "warn"));
        document.getElementById("btn-browser-back")?.addEventListener("click", () => act("back"));
        document.getElementById("btn-browser-forward")?.addEventListener("click", () => act("forward"));
        document.getElementById("btn-browser-reload")?.addEventListener("click", () => act("reload"));
        document.getElementById("btn-browser-home")?.addEventListener("click", () => this.browserGo(SITE_HOME));
        const addr = document.getElementById("browser-address") as HTMLInputElement | null;
        const go = () => { const v = addr?.value.trim(); if (v) this.browserGo(v); };
        document.getElementById("btn-browser-go")?.addEventListener("click", go);
        addr?.addEventListener("keydown", e => {
            if (e.key === "Enter") go();
            if (e.key === "Escape") { addr.blur(); this.pollBrowser(); }
        });
        // Keep the native webview glued to #browser-view as the window or sidebar resizes.
        const view = document.getElementById("browser-view");
        if (view) {
            new ResizeObserver(() => {
                if (!this.browserOpened || !this.isBrowserTabActive()) return;
                const rect = this.browserRect();
                if (rect) invoke("browser_set_bounds", rect).catch(() => {});
            }).observe(view);
        }
        // Tabs: "Open in new tab/window", target=_blank and window.open add one (site.rs).
        document.getElementById("btn-browser-newtab")?.addEventListener("click", async () => {
            if (this.scriptsOpen) this.closeScriptsPanel();
            if (!this.browserOpened) { await this.showBrowserTab(); return; }
            invoke("browser_new_tab", { url: null }).catch(e => this.log(this.t("log_browser_failed", [String(e)]), "error"));
        });
        listen("browser-tabs", (ev: any) => this.renderBrowserTabs(ev?.payload));
        // Userscripts panel.
        document.getElementById("btn-browser-scripts")?.addEventListener("click", () => {
            if (this.scriptsOpen) this.closeScriptsPanel(); else this.openScriptsPanel();
        });
        document.getElementById("btn-scripts-close")?.addEventListener("click", () => this.closeScriptsPanel());
        document.getElementById("scripts-search")?.addEventListener("input", () => this.renderScripts());
        document.getElementById("scripts-page-only")?.addEventListener("change", () => this.renderScripts());
        document.getElementById("btn-scripts-import")?.addEventListener("click", () => this.importUserscripts());
        document.getElementById("btn-scripts-folder")?.addEventListener("click", async () => {
            try {
                const dir = await invoke("userscripts_dir") as string;
                await invoke("open_folder", { path: dir });
            } catch (e) { this.log(this.t("log_scripts_failed", [String(e)]), "error"); }
        });
        // A sign-in or sign-out on the website in the Browser tab updates the Mods tab.
        listen("browser-load", (ev: any) => {
            const p = ev?.payload as { url?: string; finished?: boolean } | undefined;
            if (!p?.finished) return;
            const addrEl = document.getElementById("browser-address") as HTMLInputElement | null;
            const shown = this.browserUrlIsBlank(p.url) ? "" : (p.url || "");
            if (addrEl && document.activeElement !== addrEl && addrEl.value !== shown) addrEl.value = shown;
            if (p.url?.startsWith("https://shaggyze.website/") && Date.now() - this.lastSiteCheck > 3000) {
                this.lastSiteCheck = Date.now();
                setTimeout(() => this.refreshSiteAccount(), 1500);
            }
        });
    }

    private renderBrowserTabs(p: { tabs: { label: string; title: string; url: string }[]; active: string | null } | undefined) {
        const strip = document.getElementById("browser-tabs");
        if (!strip || !p) return;
        strip.replaceChildren();
        for (const tab of p.tabs) {
            const blank = this.browserUrlIsBlank(tab.url);
            let host = "";
            if (!blank) { try { host = new URL(tab.url).hostname; } catch { /* loading */ } }
            const label = blank ? this.t("browser_new_tab_title") : (tab.title || host || this.t("browser_new_tab_title"));
            const el = document.createElement("div");
            el.className = "browser-tab" + (tab.label === p.active ? " active" : "");
            el.setAttribute("role", "tab");
            el.title = blank ? label : ((tab.title ? tab.title + " - " : "") + tab.url);
            const name = document.createElement("span");
            name.className = "browser-tab-title";
            name.textContent = label;
            const close = document.createElement("button");
            close.className = "browser-tab-close";
            close.textContent = "×";
            close.title = this.t("browser_close_tab");
            close.setAttribute("aria-label", this.t("browser_close_tab"));
            const closeTab = () => invoke("browser_close_tab", { label: tab.label }).catch(e => this.log(this.t("log_browser_failed", [String(e)]), "warn"));
            close.addEventListener("click", ev => { ev.stopPropagation(); closeTab(); });
            // Middle click closes, as in other browsers.
            el.addEventListener("auxclick", ev => { if (ev.button === 1) { ev.preventDefault(); closeTab(); } });
            el.addEventListener("click", async () => {
                if (this.scriptsOpen) this.closeScriptsPanel();
                await invoke("browser_switch_tab", { label: tab.label }).catch(() => {});
                this.pollBrowser();
            });
            el.append(name, close);
            strip.appendChild(el);
            if (tab.label === p.active) el.scrollIntoView({ block: "nearest", inline: "nearest" });
        }
        // A blank New Tab has no address; wv.url() may not report about:blank while the
        // page is still initialising, so clear the previous tab's URL from the strip's data.
        const activeTab = p.tabs.find(t => t.label === p.active);
        const addrEl = document.getElementById("browser-address") as HTMLInputElement | null;
        if (addrEl && document.activeElement !== addrEl && activeTab && this.browserUrlIsBlank(activeTab.url)) {
            addrEl.value = "";
        }
        this.pollBrowser();
    }

    private async openScriptsPanel() {
        this.scriptsOpen = true;
        await invoke("browser_hide").catch(() => {});
        const panel = document.getElementById("browser-scripts-panel");
        if (panel) panel.style.display = "flex";
        const ph = document.getElementById("browser-placeholder");
        if (ph) ph.style.display = "none";
        document.getElementById("btn-browser-scripts")?.classList.add("active");
        await this.refreshScripts();
    }

    private closeScriptsPanel() {
        this.scriptsOpen = false;
        const panel = document.getElementById("browser-scripts-panel");
        if (panel) panel.style.display = "none";
        document.getElementById("btn-browser-scripts")?.classList.remove("active");
        if (this.isBrowserTabActive()) this.showBrowserTab();
    }

    private async refreshScripts() {
        try {
            const data = await invoke("userscripts_list") as { scripts: App["scriptsData"] };
            this.scriptsData = data.scripts;
        } catch (e) {
            this.log(this.t("log_scripts_failed", [String(e)]), "error");
        }
        this.renderScripts();
    }

    private renderScripts() {
        const list = document.getElementById("browser-scripts-list");
        if (!list) return;
        const q = ((document.getElementById("scripts-search") as HTMLInputElement | null)?.value || "").trim().toLowerCase();
        const pageOnly = (document.getElementById("scripts-page-only") as HTMLInputElement | null)?.checked ?? false;
        const all = this.scriptsData;
        const count = document.getElementById("browser-scripts-count");
        if (count) count.textContent = this.t("browser_scripts_count", [
            String(all.filter(s => s.enabled).length), String(all.length), String(all.filter(s => s.active).length)]);
        const shown = all.filter(s => (!pageOnly || s.active) &&
            (!q || s.name.toLowerCase().includes(q) || s.description.toLowerCase().includes(q)));
        list.replaceChildren();
        if (!all.length) {
            const empty = document.createElement("div");
            empty.className = "browser-scripts-empty";
            empty.textContent = this.t("browser_scripts_empty");
            list.appendChild(empty);
            return;
        }
        // Scripts running on the page first, then the rest in their saved order.
        shown.sort((a, b) => Number(b.active) - Number(a.active));
        for (const s of shown) {
            const row = document.createElement("div");
            row.className = "browser-script" + (s.enabled ? "" : " off");
            const box = document.createElement("input");
            box.type = "checkbox";
            box.checked = s.enabled;
            box.addEventListener("change", async () => {
                try {
                    await invoke("userscripts_set_enabled", { id: s.id, enabled: box.checked });
                    s.enabled = box.checked;
                    row.classList.toggle("off", !s.enabled);
                    if (count) count.textContent = this.t("browser_scripts_count", [
                        String(all.filter(x => x.enabled).length), String(all.length), String(all.filter(x => x.active).length)]);
                } catch (e) {
                    box.checked = s.enabled;
                    this.log(this.t("log_scripts_failed", [String(e)]), "error");
                }
            });
            const main = document.createElement("div");
            main.className = "browser-script-main";
            const title = document.createElement("div");
            const name = document.createElement("span");
            name.className = "browser-script-name";
            name.textContent = s.name;
            title.appendChild(name);
            if (s.version) {
                const v = document.createElement("span");
                v.className = "browser-script-ver";
                v.textContent = s.version;
                title.appendChild(v);
            }
            if (s.active) {
                const b = document.createElement("span");
                b.className = "browser-script-badge";
                b.textContent = this.t("browser_scripts_running");
                title.appendChild(b);
            }
            main.appendChild(title);
            if (s.description) {
                const d = document.createElement("div");
                d.className = "browser-script-desc";
                d.textContent = s.description;
                d.title = s.description;
                main.appendChild(d);
            }
            if (s.error) {
                const err = document.createElement("div");
                err.className = "browser-script-error";
                err.textContent = this.t("browser_scripts_error", [s.error]);
                err.title = s.error;
                main.appendChild(err);
            }
            if (s.menu.length) {
                const menu = document.createElement("div");
                menu.className = "browser-script-menu";
                for (const m of s.menu) {
                    const btn = document.createElement("button");
                    btn.className = "tab-btn";
                    btn.textContent = m.caption;
                    btn.addEventListener("click", async () => {
                        this.closeScriptsPanel();
                        invoke("userscripts_run_menu", { token: m.token, script: m.script, id: m.id })
                            .catch(e => this.log(this.t("log_scripts_failed", [String(e)]), "warn"));
                    });
                    menu.appendChild(btn);
                }
                main.appendChild(menu);
            }
            row.append(box, main);
            list.appendChild(row);
        }
    }

    private async importUserscripts() {
        const chosen = await open({
            title: this.t("dlg_import_userscripts"),
            filters: [{ name: this.t("dlg_filter_userscripts"), extensions: ["zip", "txt", "js"] }],
        });
        if (!chosen || Array.isArray(chosen)) return;
        try {
            const n = await invoke("userscripts_import", { path: chosen }) as number;
            this.log(this.t("log_scripts_imported", [String(n)]), "success");
        } catch (e) {
            this.log(this.t("log_scripts_failed", [String(e)]), "error");
        }
        await this.refreshScripts();
    }

    /** Layout values live in config.json. Older versions kept the sizes in
     *  localStorage, which a WebView2 profile reset wipes: read those once. */
    private layoutGet(key: string): number | boolean | undefined {
        const v = this.config.ui_layout?.[key];
        if (v !== undefined) return v;
        try {
            const old = localStorage.getItem(key);
            if (old !== null && old !== "" && !isNaN(Number(old))) { this.layoutSet(key, Number(old)); return Number(old); }
        } catch { /* storage unavailable */ }
        return undefined;
    }

    private layoutSet(key: string, value: number | boolean | undefined) {
        const layout = { ...(this.config.ui_layout ?? {}) };
        if (value === undefined) delete layout[key]; else layout[key] = value;
        this.config.ui_layout = layout;
        try { localStorage.removeItem(key); } catch { /* storage unavailable */ }
        void this.saveConfig();
    }

    private setupResizableList() {
        const handle = document.getElementById("list-split-handle");
        const leftPane = document.querySelector(".file-list-pane") as HTMLElement | null;
        if (!handle || !leftPane) return;

        const saved = this.layoutGet("list-split-px");
        if (typeof saved === "number") leftPane.style.flex = `0 0 ${saved}px`;

        let dragging = false;
        let startX = 0;
        let startWidth = 0;

        handle.addEventListener("mousedown", (e) => {
            dragging = true;
            startX = (e as MouseEvent).clientX;
            startWidth = leftPane.getBoundingClientRect().width;
            handle.classList.add("dragging");
            document.body.style.cursor = "col-resize";
            document.body.style.userSelect = "none";
            e.preventDefault();
        });
        document.addEventListener("mousemove", (e) => {
            if (!dragging) return;
            const delta = (e as MouseEvent).clientX - startX;
            const w = Math.max(150, Math.min(700, startWidth + delta));
            leftPane.style.flex = `0 0 ${w}px`;
        });
        document.addEventListener("mouseup", () => {
            if (!dragging) return;
            dragging = false;
            handle.classList.remove("dragging");
            document.body.style.cursor = "";
            document.body.style.userSelect = "";
            this.layoutSet("list-split-px", Math.round(leftPane.getBoundingClientRect().width));
        });
    }

    /** Horizontal handle between the tab content and the LOGS console: drag to resize the console. */
    private setupResizableConsole() {
        const handle = document.getElementById("console-split-handle");
        const consoleEl = document.querySelector(".log-container") as HTMLElement | null;
        if (!handle || !consoleEl) return;

        const saved = this.layoutGet("console-height-px");
        if (typeof saved === "number") consoleEl.style.height = `${saved}px`;

        let dragging = false;
        let startY = 0;
        let startHeight = 0;

        handle.addEventListener("mousedown", (e) => {
            dragging = true;
            startY = (e as MouseEvent).clientY;
            startHeight = consoleEl.getBoundingClientRect().height;
            handle.classList.add("dragging");
            document.body.style.cursor = "row-resize";
            document.body.style.userSelect = "none";
            e.preventDefault();
        });
        document.addEventListener("mousemove", (e) => {
            if (!dragging) return;
            // Dragging up grows the console; keep at least 80px of console and 200px of content.
            const max = Math.max(80, window.innerHeight - 200);
            const h = Math.max(80, Math.min(max, startHeight - ((e as MouseEvent).clientY - startY)));
            consoleEl.style.height = `${h}px`;
        });
        document.addEventListener("mouseup", () => {
            if (!dragging) return;
            dragging = false;
            handle.classList.remove("dragging");
            document.body.style.cursor = "";
            document.body.style.userSelect = "";
            this.layoutSet("console-height-px", Math.round(consoleEl.getBoundingClientRect().height));
        });
        handle.addEventListener("dblclick", () => {
            consoleEl.style.height = "";
            this.layoutSet("console-height-px", undefined);
        });
    }

    /** `.menu-btn` dropdowns: the toggle opens its list; picking an item or clicking elsewhere closes it. */
    private setupMenuButtons() {
        const closeAll = (except?: Element) => document.querySelectorAll(".menu-btn.open").forEach(m => {
            if (m === except) return;
            m.classList.remove("open");
            m.querySelector(".menu-btn-toggle")?.setAttribute("aria-expanded", "false");
        });
        document.querySelectorAll(".menu-btn").forEach(menu => {
            const toggle = menu.querySelector(".menu-btn-toggle");
            toggle?.addEventListener("click", (e) => {
                e.stopPropagation();
                closeAll(menu);
                const open = menu.classList.toggle("open");
                toggle.setAttribute("aria-expanded", String(open));
            });
            menu.querySelectorAll(".menu-btn-item").forEach(item => item.addEventListener("click", () => closeAll()));
        });
        document.addEventListener("click", () => closeAll());
        document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeAll(); });
    }

    private setup3dPreviewResize() {
        const handle = document.getElementById("preview-3d-resize-handle");
        const viewport = document.getElementById("three-viewport");
        if (!handle || !viewport) return;

        // The viewport flexes to the available height (min 240px, see styles.css). A
        // dragged height becomes its preferred size but may still shrink to fit.
        const MIN_H = 240;
        const setPreferred = (h: number) => { viewport.style.flex = `0 1 ${Math.max(MIN_H, h)}px`; };
        const saved = this.layoutGet("preview-3d-height");
        if (typeof saved === "number") setPreferred(saved);
        // Keep the renderer in step with layout changes (window resize, flex changes).
        if (typeof ResizeObserver !== "undefined") {
            new ResizeObserver(() => (window as any).__threeResizeFn?.()).observe(viewport);
        }

        let dragging = false;
        let startY = 0;
        let startH = 0;

        handle.addEventListener("mousedown", (e) => {
            dragging = true;
            startY = (e as MouseEvent).clientY;
            startH = viewport.getBoundingClientRect().height;
            document.body.style.cursor = "ns-resize";
            document.body.style.userSelect = "none";
            (e as MouseEvent).preventDefault();
        });
        document.addEventListener("mousemove", (e) => {
            if (!dragging) return;
            const delta = (e as MouseEvent).clientY - startY;
            setPreferred(startH + delta);
            // Notify three.js of resize if renderer is registered
            (window as any).__threeResizeFn?.();
        });
        document.addEventListener("mouseup", () => {
            if (!dragging) return;
            dragging = false;
            document.body.style.cursor = "";
            document.body.style.userSelect = "";
            this.layoutSet("preview-3d-height", Math.round(viewport.getBoundingClientRect().height));
        });
    }

    private setupForms() {
        // Browse Buttons
        document.getElementById("btn-browse-extract-in")?.addEventListener("click", async () => {
            const isFullSeq = (document.getElementById("extract-full-sequence") as HTMLInputElement).checked;
            const path = isFullSeq
                ? await open({ directory: true })
                : await open({ filters: [{ name: this.t("dlg_filter_mabi_archive"), extensions: ["it", "pack"] }] });
            if (path && !Array.isArray(path)) {
                (document.getElementById("extract-input") as HTMLInputElement).value = path;
                this.handlePathAutoFill("extract-input", path);
            }
        });
        document.getElementById("btn-browse-extract-out")?.addEventListener("click", async () => {
            const path = await open({ directory: true });
            if (path && !Array.isArray(path)) (document.getElementById("extract-output") as HTMLInputElement).value = path;
        });
        document.getElementById("btn-browse-pack-in")?.addEventListener("click", async () => {
            const path = await open({ directory: true });
            if (path && !Array.isArray(path)) {
                (document.getElementById("pack-input") as HTMLInputElement).value = path;
                this.handlePathAutoFill("pack-input", path);
            }
        });
        document.getElementById("btn-browse-pack-out")?.addEventListener("click", async () => {
            const path = await save({ filters: [{ name: this.t("dlg_filter_mabi_archive"), extensions: ["it"] }] });
            if (path) (document.getElementById("pack-output") as HTMLInputElement).value = path;
        });
        const updatePackTemplate = () => {
            const useTemplate = !!(document.getElementById("pack-template") as HTMLInputElement).value.trim();
            for (const id of ["pack-key", "pack-entries-key", "pack-encrypt-files", "pack-formats", "pack-iv"]) {
                (document.getElementById(id) as HTMLInputElement).disabled = useTemplate;
            }
        };
        document.getElementById("pack-template")?.addEventListener("input", updatePackTemplate);
        document.getElementById("btn-browse-pack-template")?.addEventListener("click", async () => {
            const path = await open({ filters: [{ name: this.t("dlg_filter_original_archive"), extensions: ["it"] }] });
            if (path && !Array.isArray(path)) {
                (document.getElementById("pack-template") as HTMLInputElement).value = path;
                updatePackTemplate();
            }
        });
        document.getElementById("btn-browse-list")?.addEventListener("click", async () => {
            const isFullSeq = (document.getElementById("list-full-sequence") as HTMLInputElement).checked;
            const path = isFullSeq
                ? await open({ directory: true })
                : await open({ filters: [{ name: this.t("dlg_filter_mabi_archive"), extensions: ["it", "pack"] }] });
            if (path && !Array.isArray(path)) {
                (document.getElementById("list-input") as HTMLInputElement).value = path;
                this.runList();
            }
        });
        document.getElementById("list-input")?.addEventListener("keydown", (e) => {
            if ((e as KeyboardEvent).key === "Enter") this.runList();
        });
        document.getElementById("btn-browse-differ-old")?.addEventListener("click", async () => {
            const path = await open({ directory: true });
            if (path && !Array.isArray(path)) (document.getElementById("differ-old") as HTMLInputElement).value = path;
        });
        document.getElementById("btn-browse-differ-new")?.addEventListener("click", async () => {
            const path = await open({ directory: true });
            if (path && !Array.isArray(path)) (document.getElementById("differ-new") as HTMLInputElement).value = path;
        });
        document.getElementById("btn-browse-differ-out")?.addEventListener("click", async () => {
            const path = await save({ filters: [{ name: this.t("dlg_filter_mabi_archive"), extensions: ["it"] }] });
            if (path) (document.getElementById("differ-output") as HTMLInputElement).value = path;
        });

        // Run Buttons
        document.getElementById("extract-run")?.addEventListener("click", () => this.runExtract());
        document.getElementById("pack-run")?.addEventListener("click", () => this.runPack());
        document.getElementById("differ-run")?.addEventListener("click", () => this.runDiffer());

        // Settings
        document.getElementById("settings-theme")?.addEventListener("change", (e) => {
            this.config.theme = (e.target as HTMLSelectElement).value;
            // Color overrides were painted over the old theme and would hide the new
            // one. Only the font settings carry over; saved custom themes stay
            // loadable from the customizer.
            const o = this.config.theme_overrides ?? {};
            this.config.theme_overrides = { font_size: o.font_size, font_family: o.font_family };
            this.applyTheme();
            this.saveConfig();
        });
        document.getElementById("settings-lang")?.addEventListener("change", async (e) => {
            this.config.locale = (e.target as HTMLSelectElement).value;
            this.translateUI();
            await this.saveConfig();
            // Re-register shell verbs so context menu labels match the new language
            if (this.config.associate_it || this.config.associate_pack || this.config.associate_dds || this.config.associate_pmg || this.config.associate_xmlcompiled) {
                try {
                    await invoke("register_associations", {
                        it: this.config.associate_it,
                        pack: this.config.associate_pack,
                        itFull: this.config.associate_it_full,
                        itDesc: this.t("shell_open_it"),
                        packDesc: this.t("shell_open_pack"),
                        itFullDesc: this.t("shell_open_full"),
                        dds: this.config.associate_dds,
                        pmg: this.config.associate_pmg,
                        xmlcompiled: this.config.associate_xmlcompiled
                    });
                } catch (_) { /* silent — not admin, will be applied next time btn_admin is clicked */ }
            }
        });
        document.getElementById("settings-log")?.addEventListener("change", (e) => {
            this.config.log_level = (e.target as HTMLSelectElement).value;
            this.saveConfig();
        });
        document.getElementById("settings-region-key")?.addEventListener("input", (e) => {
            this.config.region_key = (e.target as HTMLInputElement).value;
            this.saveConfig();
        });
        document.getElementById("settings-write-salt")?.addEventListener("input", (e) => {
            this.config.write_salt = (e.target as HTMLInputElement).value;
            this.saveConfig();
        });
        document.getElementById("settings-pack-v1-version")?.addEventListener("change", (e) => {
            const v = parseInt((e.target as HTMLInputElement).value, 10);
            if (v > 0) { this.config.pack_v1_version = v; this.saveConfig(); }
        });
        document.getElementById("settings-sequence-ignore")?.addEventListener("input", (e) => {
            const lines = (e.target as HTMLTextAreaElement).value
                .split('\n').map(s => s.trim()).filter(s => s.length > 0);
            this.config.sequence_ignore_list = lines;
            this.saveConfig();
        });

        const toggleIds = [
            { id: "settings-assoc-it", prop: "associate_it" },
            { id: "settings-assoc-pack", prop: "associate_pack" },
            { id: "settings-assoc-it-full", prop: "associate_it_full" },
            { id: "settings-assoc-dds", prop: "associate_dds" },
            { id: "settings-assoc-pmg", prop: "associate_pmg" },
            { id: "settings-assoc-xmlcompiled", prop: "associate_xmlcompiled" },
            { id: "settings-auto-png", prop: "auto_convert_png" },
            { id: "settings-auto-dds", prop: "auto_convert_dds" },
            { id: "settings-fetch-remote-salts", prop: "fetch_remote_salts" },
            { id: "settings-app-update-check", prop: "app_update_check" },
            { id: "settings-app-auto-update", prop: "app_auto_update" },
            { id: "settings-mods-auto-update", prop: "mods_auto_update" },
            { id: "settings-launcher-auto-launch", prop: "launcher_auto_launch" },
            { id: "settings-launcher-auto-launch-all", prop: "launcher_auto_launch_all" },
            { id: "settings-launcher-minimize-on-launch", prop: "launcher_minimize_on_launch" },
            { id: "settings-auto-features", prop: "auto_convert_features" },
            { id: "settings-auto-pmg", prop: "auto_convert_pmg" },
            { id: "extract-auto-png", prop: "auto_convert_png" },
            { id: "pack-auto-dds", prop: "auto_convert_dds" },
            { id: "settings-startup-extract", prop: "startup_auto_extract" },
            { id: "settings-startup-switch", prop: "startup_auto_switch" },
            { id: "list-full-sequence", prop: "list_full_sequence" },
            { id: "extract-full-sequence", prop: "list_full_sequence" },
            { id: "settings-list-auto-expand", prop: "list_auto_expand" },
            { id: "audio-autoplay", prop: "audio_autoplay" },
            { id: "settings-audio-autoplay", prop: "audio_autoplay" },
            { id: "audio-loop", prop: "audio_loop" },
            { id: "settings-audio-loop", prop: "audio_loop" },
        ];

        toggleIds.forEach(t => {
            const el = document.getElementById(t.id) as HTMLInputElement;
            if (el) {
                el.addEventListener("change", (e) => {
                    (this.config as any)[t.prop] = (e.target as HTMLInputElement).checked;
                    this.saveConfig();
                    this.syncSettingsUI();
                });
            }
        });

        // Radio group for auto-select mode
        document.querySelectorAll('input[name="list-auto-select"]').forEach(radio => {
            radio.addEventListener("change", (e) => {
                const val = (e.target as HTMLInputElement).value as "none" | "first" | "all";
                this.config.list_auto_select = val;
                this.saveConfig();
            });
        });

        ["extract", "pack", "differ"].forEach(p => this.setupSaltCombo(p));

        document.getElementById("btn_admin")?.addEventListener("click", async () => {
            try {
                await invoke("register_associations", {
                    it: this.config.associate_it,
                    pack: this.config.associate_pack,
                    itFull: this.config.associate_it_full,
                    itDesc: this.t("shell_open_it"),
                    packDesc: this.t("shell_open_pack"),
                    itFullDesc: this.t("shell_open_full"),
                    dds: this.config.associate_dds,
                    pmg: this.config.associate_pmg,
                    xmlcompiled: this.config.associate_xmlcompiled
                });
                this.log(this.t("log_registry_updated"), "success");
            } catch (e) { this.log(this.t("log_registry_error", [String(e)]), "error"); }
        });

        document.getElementById("btn_wipe")?.addEventListener("click", () => this.wipeHistory());

        // Config path / portable mode controls
        const refreshConfigPath = async () => {
            const p = await invoke<string>("get_config_path_str");
            const el = document.getElementById("config-path-display") as HTMLInputElement | null;
            if (el) el.value = p;
        };
        const refreshPortableToggle = async () => {
            const portable = await invoke<boolean>("is_portable_mode");
            const el = document.getElementById("settings-portable-mode") as HTMLInputElement | null;
            if (el) el.checked = portable;
        };
        refreshConfigPath();
        refreshPortableToggle();

        const parallelEl = document.getElementById("settings-parallel-ops") as HTMLInputElement | null;
        if (parallelEl) parallelEl.checked = this.config.parallel_ops ?? true;
        parallelEl?.addEventListener("change", () => { this.config.parallel_ops = parallelEl.checked; this.saveConfig(); });

        const trayEl = document.getElementById("settings-minimize-to-tray") as HTMLInputElement | null;
        if (trayEl) trayEl.checked = this.config.minimize_to_tray ?? false;
        trayEl?.addEventListener("change", () => { this.config.minimize_to_tray = trayEl.checked; this.saveConfig(); });

        // Start with Windows: a quoted HKCU Run entry with --minimized (starts in the tray).
        const autoStartEl = document.getElementById("settings-start-with-windows") as HTMLInputElement | null;
        if (!navigator.userAgent.includes("Windows")) {
            document.getElementById("settings-start-with-windows-row")?.remove();
        } else if (autoStartEl) {
            invoke("get_start_with_windows").then(v => { autoStartEl.checked = !!v; }).catch(() => {});
            autoStartEl.addEventListener("change", async () => {
                try {
                    await invoke("set_start_with_windows", { enabled: autoStartEl.checked });
                } catch (e) {
                    autoStartEl.checked = !autoStartEl.checked;
                    this.log(this.t("log_start_with_windows_failed", [String(e)]), "error");
                }
            });
        }

        // In-app REST API (same server as `mabi-patcher serve`, loopback only).
        const apiChk = document.getElementById("settings-api-enabled") as HTMLInputElement | null;
        const apiPortEl = document.getElementById("settings-api-port") as HTMLInputElement | null;
        if (apiChk) apiChk.checked = this.config.api_enabled ?? false;
        if (apiPortEl) apiPortEl.value = String(this.config.api_port ?? 7331);
        const applyApi = async () => {
            const port = Math.min(65535, Math.max(1, parseInt(apiPortEl?.value ?? "7331", 10) || 7331));
            if (apiPortEl) apiPortEl.value = String(port);
            this.config.api_enabled = apiChk?.checked ?? false;
            this.config.api_port = port;
            this.saveConfig();
            try {
                if (this.config.api_enabled) {
                    const bound = await invoke<number>("api_start", { port });
                    this.log(this.t("log_api_started", [String(bound)]));
                } else {
                    await invoke("api_stop");
                    this.log(this.t("log_api_stopped"));
                }
            } catch (err) {
                this.log(this.t("log_api_start_failed", [String(err)]), "error");
                if (apiChk) apiChk.checked = false;
                this.config.api_enabled = false;
                this.saveConfig();
            }
            await this.refreshApiBadge();
        };
        apiChk?.addEventListener("change", applyApi);
        apiPortEl?.addEventListener("change", () => { if (apiChk?.checked) applyApi(); else { this.config.api_port = parseInt(apiPortEl.value, 10) || 7331; this.saveConfig(); } });
        this.refreshApiBadge();

        document.getElementById("settings-portable-mode")?.addEventListener("change", async (e) => {
            const enable = (e.target as HTMLInputElement).checked;
            try {
                await invoke("set_portable_mode", { enable });
                await refreshConfigPath();
            } catch (err) {
                alert(this.t("msg_portable_switch_failed", [String(err)]));
                await refreshPortableToggle(); // revert toggle
            }
        });
        document.getElementById("btn_open_config_dir")?.addEventListener("click", async () => {
            const p = await invoke<string>("get_config_path_str");
            // Use /select to highlight the file in Explorer; works on both / and \ paths
            await invoke("execute_terminal_command", { command: `explorer /select,"${p}"` });
        });
        document.getElementById("btn_reset_config")?.addEventListener("click", async () => {
            if (!confirm(this.t("confirm_reset_config"))) return;
            await invoke("reset_config");
            location.reload();
        });
        document.getElementById("btn_wipe_assoc")?.addEventListener("click", async () => {
            if (!confirm(this.t("confirm_wipe_assoc"))) return;
            await invoke("wipe_registry_associations");
            alert(this.t("msg_wipe_assoc_done"));
        });

        // List tab additional actions
        document.getElementById("ctxConvIt")?.addEventListener("click", () => this.convertTo("it"));
        document.getElementById("ctxConvPack")?.addEventListener("click", () => this.convertTo("pack"));
        document.getElementById("extractSelected")?.addEventListener("click", () => this.extractSelected());
        document.getElementById("extractAll")?.addEventListener("click", () => this.extractAll());

        // File Search
        document.getElementById("file-search-filter")?.addEventListener("input", (e) => {
            const filter = (e.target as HTMLInputElement).value.toLowerCase();
            this.renderTree(filter);
        });

        // Terminal handling
        document.getElementById("terminal-input")?.addEventListener("keydown", (e) => {
            if ((e as KeyboardEvent).key === "Enter") {
                const input = e.target as HTMLInputElement;
                this.handleTerminalCommand(input.value);
                input.value = "";
            }
        });

        // Preview Tab switching
        document.querySelectorAll(".preview-tab-btn").forEach(btn => {
            btn.addEventListener("click", () => {
                const target = btn.getAttribute("data-ptab");
                if (!target) return;

                document.querySelectorAll(".preview-tab-btn").forEach(b => b.classList.remove("active"));
                btn.classList.add("active");

                document.querySelectorAll(".preview-tab-content").forEach(c => c.classList.remove("active"));
                // "visual" tab restores the actual preview container (audio/3d/visual)
                const actualId = (target === "visual") ? this._activePreviewContainer : `preview-${target}`;
                document.getElementById(actualId)?.classList.add("active");
            });
        });
    }

    private handlePathAutoFill(sourceId: string, path: string) {
        if (sourceId === "extract-input") {
            const outInput = document.getElementById("extract-output") as HTMLInputElement;
            if (!outInput.value) {
                const lastSep = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
                outInput.value = lastSep !== -1 ? path.substring(0, lastSep) : path;
            }
        } else if (sourceId === "pack-input") {
            const outInput = document.getElementById("pack-output") as HTMLInputElement;
            if (!outInput.value) {
                const cleanPath = path.replace(/[/\\]$/, "");
                const lastSep = Math.max(cleanPath.lastIndexOf("\\"), cleanPath.lastIndexOf("/"));
                const folderName = lastSep !== -1 ? cleanPath.substring(lastSep + 1) : cleanPath;
                const parentDir = lastSep !== -1 ? cleanPath.substring(0, lastSep) : cleanPath;
                outInput.value = `${parentDir}${path.includes("\\") ? "\\" : "/"}${folderName}.it`;
            }
        }
    }

    private async saveConfig() {
        try {
            await invoke("set_config", { config: this.config });
        } catch (e) { console.error("Save config error", e); this.log(this.t("log_config_save_failed", [String(e)]), "error"); }
    }

    private log(message: string, level: string = "info", fromRust: boolean = false) {
        const logView = document.getElementById("log-view");
        if (!logView) return;

        const entry = document.createElement("div");
        entry.className = `log-entry ${level}`;
        const time = new Date().toLocaleTimeString();
        entry.textContent = `[${time}] ${message}`;
        logView.appendChild(entry);
        logView.scrollTop = logView.scrollHeight;

        // Forward JS-originated messages to log.txt (Rust messages are already written by the file logger)
        if (!fromRust) {
            const fileLevel = level === "success" ? "info" : level;
            invoke("log_to_file", { level: fileLevel, message }).catch(() => {});
        }
    }

    private async runExtract() {
        if (this._taskStartTime !== null) {
            await message(this.t("msg_task_running"), { title: this.t("dlg_task_in_progress"), kind: "warning" });
            return;
        }
        const input = (document.getElementById("extract-input") as HTMLInputElement).value;
        const output = (document.getElementById("extract-output") as HTMLInputElement).value;
        const key = (document.getElementById("extract-key") as HTMLInputElement).value || null;
        const filterStr = (document.getElementById("extract-filters") as HTMLInputElement).value;
        const filters = filterStr.split(',').map(f => f.trim()).filter(f => f.length > 0);

        if (!input || !output) {
            await message(this.t("msg_extract_missing_fields"), { title: this.t("dlg_missing_fields"), kind: "error" });
            return;
        }
        this._taskStartTime = Date.now();
        this.updateProgress(0, this.t("msg_extracting"));
        try {
            await invoke("extract_pack_to", { input, output, key, filters });
            this.log(this.t("extract_success", [input]), "success");
            this.addActivity(this.t("extract_success", [input]));
        } catch (e) {
            this._taskStartTime = null;
            this.updateProgress(0, "");
            this.log(this.t("msg_error_fmt", [String(e)]), "error");
        }
    }

    private async runPack() {
        if (this._taskStartTime !== null) {
            await message(this.t("msg_task_running"), { title: this.t("dlg_task_in_progress"), kind: "warning" });
            return;
        }
        const input = (document.getElementById("pack-input") as HTMLInputElement).value;
        const output = (document.getElementById("pack-output") as HTMLInputElement).value;
        const key = (document.getElementById("pack-key") as HTMLInputElement).value;
        const template = (document.getElementById("pack-template") as HTMLInputElement).value.trim();
        const entriesKey = (document.getElementById("pack-entries-key") as HTMLInputElement).value;
        const encryptFiles = (document.getElementById("pack-encrypt-files") as HTMLInputElement).checked;
        const formatsStr = (document.getElementById("pack-formats") as HTMLInputElement).value;
        const formats = formatsStr.split(',').map(f => f.trim()).filter(f => f.length > 0);
        const ivVal = parseInt((document.getElementById("pack-iv") as HTMLInputElement).value) || 0;

        if (!input || !output || (!key && !template)) {
            await message(this.t("msg_pack_missing_fields"), { title: this.t("dlg_missing_fields"), kind: "error" });
            return;
        }

        let confirmNativeName = false;
        if (/(?:^|[\\/])data_\d{5}\.it$/.test(output)) {
            confirmNativeName = await ask(this.t("pack_native_warning"), {
                title: this.t("pack_validation_title"), kind: "warning"
            });
            if (!confirmNativeName) return;
        }

        this._taskStartTime = Date.now();
        this.updateProgress(0, this.t("msg_packing"));
        let pathPrefix: string | null = null;
        try {
            const hasDataFolder = await invoke("check_data_folder", { path: input }) as boolean;
            if (!hasDataFolder && this.config.pack_wrap_mode !== "none") {
                const doWrap = await ask(this.t("dataWrapPrompt"), {
                    title: this.t("dataWrapTitle"),
                    kind: 'warning'
                });
                if (doWrap) {
                    pathPrefix = await this.resolveWrapPrefix(input);
                }
            }

            await invoke("create_archive", {
                input,
                output,
                key,
                formats,
                iv: ivVal,
                pathPrefix,
                options: template
                    ? { template_archive: template, confirm_native_name: confirmNativeName }
                    : { entries_key: entriesKey || null, encrypt_files: encryptFiles, confirm_native_name: confirmNativeName }
            });
            this.log(this.t("pack_success", [output]), "success");
            this.addActivity(this.t("pack_success", [output]));
        } catch (e) {
            this._taskStartTime = null;
            this.updateProgress(0, "");
            this.log(this.t("msg_error_fmt", [String(e)]), "error");
            await message(`${e}\n\n${this.t("pack_resubmit")}`, {
                title: this.t("pack_validation_title"), kind: "error"
            });
        }
    }

    private async resolveWrapPrefix(sourcePath: string): Promise<string> {
        const mode = this.config.pack_wrap_mode;
        if (mode === "structure") {
            const detected = await invoke("detect_data_prefix", { path: sourcePath }) as string | null;
            return detected ?? "data";
        }
        if (mode === "data") {
            return "data";
        }
        // "ask" — detect and offer second dialog
        const detected = await invoke("detect_data_prefix", { path: sourcePath }) as string | null;
        let useStructure = false;
        if (detected && detected !== "data") {
            useStructure = await ask(
                this.t("dataStructurePrompt", [detected]),
                { title: this.t("dataStructureTitle"), okLabel: this.t("dataStructureYes"), cancelLabel: this.t("dataStructureNo") }
            );
        }
        const prefix = useStructure ? detected! : "data";
        // Offer to remember
        const remember = await ask(this.t("dataRememberPrompt"), { title: this.t("dataRememberTitle") });
        if (remember) {
            this.config.pack_wrap_mode = useStructure ? "structure" : "data";
            await invoke("set_config", { config: this.config });
        }
        return prefix;
    }

    private async runList(forceFullSeq = false) {
        const input = (document.getElementById("list-input") as HTMLInputElement).value;
        if (!input) return;

        const isFullSeq = forceFullSeq || (document.getElementById("list-full-sequence") as HTMLInputElement).checked;

        this.updateProgress(0, this.t("preview_loading"), true);
        let res: PackListResponse;
        try {
            if (isFullSeq) {
                // If input is a file, get parent directory; if it's already a directory, use it directly
                const isFile = input.toLowerCase().endsWith(".it") || input.toLowerCase().endsWith(".pack");
                const lastIdx = Math.max(input.lastIndexOf("/"), input.lastIndexOf("\\"));
                const dir = isFile ? (lastIdx !== -1 ? input.substring(0, lastIdx) : ".") : input;
                this.log(this.t("log_loading_sequence", [dir]));
                this._taskStartTime = Date.now();
                res = await invoke("list_sequence_contents", { folder: dir, key: null }) as PackListResponse;
                this.loadedEntries = res.entries;
                this.currentArchive = dir;
            } else {
                res = await invoke("list_pack_contents", { input, key: null }) as PackListResponse;
                this.loadedEntries = res.entries;
                this.currentArchive = input;
            }
            this.previewCache.clear();
            this._taskStartTime = null;
            this.updateProgress(100, "");
            setTimeout(() => this.updateProgress(0, ""), 600);
            this.renderTree();
            // Restore any deferred pending changes saved from a previous session
            try {
                const saved = await invoke("load_pending_changes", { archive: this.currentArchive }) as Array<{op: string; [k: string]: string}>;
                this.vfsPending = saved;
                if (saved.length > 0) {
                    this.log(this.t("log_vfs_restored", [String(saved.length)]), "info");
                }
            } catch (_e) {
                this.vfsPending = [];
            }
            this.renderVfsPending();
            document.getElementById("vfs-toolbar")?.classList.remove("hidden");
            this.log(this.t("filesLoaded", [this.loadedEntries.length.toString()]), "success");
            // Fill in the discovered salt so the user can see what key was used
            const detailSalt = res.details.salt;
            if (detailSalt && detailSalt !== "SEQUENCE" && detailSalt !== "UNENCRYPTED" && detailSalt !== "N/A") {
                const keyField = document.getElementById("extract-key") as HTMLInputElement;
                if (keyField) keyField.value = detailSalt;
            }
            const hasDataFolder = this.loadedEntries.some(e => {
                const first = e.name.split(/[\\/]/)[0].toLowerCase();
                return first === "data";
            });
            if (!hasDataFolder && this.loadedEntries.length > 0) {
                this.log(this.t("archiveNoDataWarn"), "warn");
            }
        } catch (e) {
            this._taskStartTime = null;
            this.updateProgress(0, "");
            this.log(this.t("msg_error_fmt", [String(e)]), "error");
        }
    }
    private async runDiffer() {
        const base = (document.getElementById("differ-old") as HTMLInputElement).value;
        const modified = (document.getElementById("differ-new") as HTMLInputElement).value;
        const output = (document.getElementById("differ-output") as HTMLInputElement).value;
        const key = (document.getElementById("differ-key") as HTMLInputElement).value;

        if (!base || !modified || !output || !key) {
            await message(this.t("msg_differ_missing_fields"), { title: this.t("dlg_missing_fields"), kind: "error" });
            return;
        }

        try {
            await invoke("create_patch", { base, modified, output, key });
            this.log(this.t("diff_success", [output]), "success");
        } catch (e) { this.log(this.t("msg_error_fmt", [String(e)]), "error"); }
    }

    private renderTree(filter: string = "") {
        const tree = document.getElementById("file-tree")!;
        tree.innerHTML = "";

        if (this.loadedEntries.length === 0) {
            const emptyEl = document.createElement("div");
            emptyEl.id = "file-tree-empty";
            emptyEl.className = "tree-empty-state";
            emptyEl.textContent = this.t("tree_empty");
            tree.appendChild(emptyEl);
            return;
        }

        const autoExpand = !!filter && this.config.list_auto_expand;
        const selectMode = filter ? (this.config.list_auto_select || "none") : "none";
        const firstMatch = { row: null as HTMLElement | null, entry: null as AggregateEntry | null };
        const allMatchRows: Array<{ row: HTMLElement; entry: AggregateEntry }> = [];

        const filtered = filter ? this.loadedEntries.filter(e => e.name.toLowerCase().includes(filter)) : this.loadedEntries;

        // Group by folder
        const root: any = { nodes: {}, files: [] };
        filtered.forEach(e => {
            const parts = e.name.split(/[\\/¥₩]/);
            let curr = root;
            for (let i = 0; i < parts.length - 1; i++) {
                if (!curr.nodes[parts[i]]) curr.nodes[parts[i]] = { nodes: {}, files: [] };
                curr = curr.nodes[parts[i]];
            }
            curr.files.push(e);
        });

        const buildNode = (name: string, node: any, path: string) => {
            const container = document.createElement("div");
            container.className = "tree-node";
            container.style.marginLeft = path ? "15px" : "0";

            const row = document.createElement("div");
            row.className = "tree-row folder";
            row.dataset.path = path.replace(/\/$/, "");
            row.style.display = "flex";
            row.style.alignItems = "center";

            const fcb = document.createElement("input");
            fcb.type = "checkbox";
            fcb.className = "tree-cb tree-cb-folder";
            fcb.onclick = (ev) => {
                ev.stopPropagation();
                sub.querySelectorAll<HTMLInputElement>(".tree-cb").forEach(c => { c.checked = fcb.checked; });
            };

            const icon = document.createElement("span");
            icon.className = "tree-icon";
            icon.textContent = "[+] ";
            icon.style.fontFamily = "monospace";
            icon.style.whiteSpace = "pre";

            const label = document.createElement("span");
            label.textContent = name;

            row.appendChild(fcb);
            row.appendChild(icon);
            row.appendChild(label);
            container.appendChild(row);

            const sub = document.createElement("div");
            sub.className = "tree-sub";
            sub.style.display = autoExpand ? "block" : "none";
            if (autoExpand) icon.textContent = "[-] ";

            row.onclick = () => {
                const isOpen = sub.style.display !== "none";
                sub.style.display = isOpen ? "none" : "block";
                icon.textContent = isOpen ? "[+] " : "[-] ";
            };

            for (const n in node.nodes) {
                sub.appendChild(buildNode(n, node.nodes[n], path + n + "/"));
            }

            node.files.sort((a: any, b: any) => a.name.localeCompare(b.name)).forEach((f: AggregateEntry) => {
                const frow = document.createElement("div");
                frow.className = "tree-item";
                frow.dataset.path = f.name;
                frow.style.marginLeft = "20px";
                frow.style.display = "flex";
                frow.style.alignItems = "center";
                frow.style.padding = "2px 5px";
                frow.style.cursor = "pointer";

                const cb = document.createElement("input");
                cb.type = "checkbox";
                cb.className = "tree-cb";
                cb.dataset.path = f.name;
                cb.onclick = (ev) => ev.stopPropagation();

                const flabel = document.createElement("span");
                const fname = f.name.split(/[\\/¥₩]/).pop() || f.name;
                flabel.textContent = fname;
                flabel.style.flex = "1";

                frow.appendChild(cb);
                frow.appendChild(flabel);
                
                frow.onclick = () => this.selectFile(f, frow);
                frow.oncontextmenu = (ev) => {
                    ev.preventDefault();
                    this.showContextMenu(ev, f);
                };

                if (!firstMatch.row) { firstMatch.row = frow; firstMatch.entry = f; }
                allMatchRows.push({ row: frow, entry: f });
                sub.appendChild(frow);
            });

            container.appendChild(sub);
            return container;
        };

        for (const n in root.nodes) tree.appendChild(buildNode(n, root.nodes[n], ""));
        root.files.forEach((f: AggregateEntry) => {
            const frow = document.createElement("div");
            frow.className = "tree-item";
            frow.innerHTML = `<input type="checkbox" class="tree-cb" data-path="${f.name}"> <span>${f.name}</span>`;
            frow.dataset.path = f.name;
            frow.onclick = () => this.selectFile(f, frow);
            frow.oncontextmenu = (ev) => {
                ev.preventDefault();
                this.showContextMenu(ev, f);
            };
            if (!firstMatch.row) { firstMatch.row = frow; firstMatch.entry = f; }
            allMatchRows.push({ row: frow, entry: f });
            tree.appendChild(frow);
        });

        if (selectMode === "first" && firstMatch.row && firstMatch.entry) {
            this.selectFile(firstMatch.entry, firstMatch.row);
            firstMatch.row.scrollIntoView({ block: "nearest" });
        } else if (selectMode === "all" && allMatchRows.length > 0) {
            // Highlight all matches; open preview for first
            allMatchRows.forEach(m => m.row.style.background = "color-mix(in srgb, var(--accent-cyan) 12%, transparent)");
            this.selectFile(allMatchRows[0].entry, allMatchRows[0].row);
            allMatchRows[0].row.scrollIntoView({ block: "nearest" });
        }
        this.vfsPaintSelection();
    }

    private showContextMenu(ev: MouseEvent, entry: AggregateEntry) {
        const menu = document.getElementById("custom-menu")!;
        menu.style.display = "block";
        menu.style.left = `${ev.pageX}px`;
        menu.style.top = `${ev.pageY}px`;

        const extractBtn    = document.getElementById("menu-extract")!;
        const copyNameBtn   = document.getElementById("menu-copy-name")!;
        const copyKeyBtn    = document.getElementById("menu-copy-key")!;
        const convPngBtn    = document.getElementById("menu-conv-png")!;
        const convDdsBtn    = document.getElementById("menu-conv-dds")!;
        const renameBtn     = document.getElementById("menu-rename")!;
        const deleteBtn     = document.getElementById("menu-delete")!;
        const renameDiv     = document.getElementById("menu-divider-rename")!;
        const convXmlBtn    = document.getElementById("menu-conv-xml")!;
        const convObjBtn    = document.getElementById("menu-conv-obj")!;
        // Folder/multi-select actions are enabled by the tree's own contextmenu handler
        const extractSelBtn = document.getElementById("menu-extract-sel");
        if (extractSelBtn) extractSelBtn.style.display = "none";
        extractBtn.style.display = "block";

        const closeMenu = () => {
            menu.style.display = "none";
            document.removeEventListener("click", closeMenu);
            document.removeEventListener("contextmenu", closeMenu as any);
        };
        setTimeout(() => {
            document.addEventListener("click", closeMenu);
            document.addEventListener("contextmenu", closeMenu as any);
        }, 10);

        extractBtn.onclick = async () => {
            const fileName = entry.name.split(/[\\/¥₩]/).pop() || "extracted_file";
            const dest = await save({ defaultPath: fileName });
            if (dest) {
                const skey = (entry.salt_used === "N/A" || entry.salt_used === "Search/Default") ? null : entry.salt_used;
                try {
                    await invoke("extract_file_to", {
                        archive: entry.source_archive,
                        entry: entry.name,
                        dest: dest,
                        key: skey
                    });
                    this.log(this.t("extract_success", [dest]), "success");
                } catch(e) { this.log(this.t("msg_error_fmt", [String(e)]), "error"); }
            }
        };

        copyNameBtn.onclick = () => {
            navigator.clipboard.writeText(entry.name);
            this.log(this.t("log_name_copied"));
        };
        copyKeyBtn.onclick = () => {
            navigator.clipboard.writeText(entry.salt_used);
            this.log(this.t("log_salt_copied"));
        };

        // Rename / Delete — only when archive is loaded in edit mode
        const canEdit = !!this.currentArchive;
        renameDiv.style.display  = canEdit ? "block" : "none";
        renameBtn.style.display  = canEdit ? "block" : "none";
        deleteBtn.style.display  = canEdit ? "block" : "none";

        renameBtn.onclick = () => {
            const newName = prompt(this.t("prompt_rename_path"), entry.name);
            if (!newName || newName === entry.name) return;
            this.vfsPending.push({ op: "rename", from: entry.name, to: newName });
            this.renderVfsPending();
        };
        deleteBtn.onclick = () => {
            this.vfsPending.push({ op: "delete", path: entry.name });
            this.renderVfsPending();
        };

        // Conversion options — by file extension
        const lname = entry.name.toLowerCase();
        const isDds = lname.endsWith(".dds");
        const isPng = lname.endsWith(".png");
        const isXmlCompiled = lname.endsWith(".xml.compiled");
        const isPmg = lname.endsWith(".pmg");

        convPngBtn.style.display = isDds ? "block" : "none";
        convDdsBtn.style.display = isPng ? "block" : "none";
        convXmlBtn.style.display = isXmlCompiled ? "block" : "none";
        convObjBtn.style.display = isPmg ? "block" : "none";

        convPngBtn.onclick = async () => {
            try {
                const out = await save({ defaultPath: entry.name.replace(/\.dds$/i, ".png") });
                if (out) {
                    await invoke("run_convert", { input: entry.source_archive, output: out, key: entry.salt_used, wrapData: false });
                    this.log(this.t("log_converted_png", [out]), "success");
                }
            } catch(e) { this.log(this.t("patcher_failed", [String(e)]), "error"); }
        };

        convDdsBtn.onclick = async () => {
            try {
                const out = await save({ defaultPath: entry.name.replace(/\.png$/i, ".dds") });
                if (out) {
                    await invoke("run_convert", { input: entry.source_archive, output: out, key: entry.salt_used, wrapData: false });
                    this.log(this.t("log_converted_dds", [out]), "success");
                }
            } catch(e) { this.log(this.t("patcher_failed", [String(e)]), "error"); }
        };

        convXmlBtn.onclick = async () => {
            try {
                const xml = await invoke("convert_xml_compiled", {
                    archivePath: entry.source_archive,
                    entryPath: entry.name,
                    key: entry.salt_used || null,
                }) as string;
                // Show in a save dialog
                const baseName = entry.name.replace(/\.compiled$/i, "");
                const out = await save({ defaultPath: baseName });
                if (out) {
                    await writeTextFile(out, xml);
                    this.log(this.t("log_decompiled_xml", [out]), "success");
                }
            } catch(e) { this.log(this.t("log_decompile_failed", [String(e)]), "error"); }
        };

        convObjBtn.onclick = async () => {
            try {
                const obj = await invoke("export_pmg_obj", {
                    archivePath: entry.source_archive,
                    entryPath: entry.name,
                    key: entry.salt_used || null,
                }) as string;
                const baseName = entry.name.replace(/\.pmg$/i, ".obj");
                const out = await save({ defaultPath: baseName });
                if (out) {
                    await writeTextFile(out, obj);
                    this.log(this.t("log_exported_obj", [out]), "success");
                }
            } catch(e) { this.log(this.t("log_obj_export_failed", [String(e)]), "error"); }
        };
    }

    private xmlPrettyPrint(xml: string): string {
        const tab = "  ";
        let result = "";
        let indent = 0;
        const tokens = xml.match(/<!--[\s\S]*?-->|<[^>]+>|[^<]+/g) || [];
        for (const token of tokens) {
            const t = token.trim();
            if (!t) continue;
            if (t.startsWith("<!--")) {
                result += "\n" + tab.repeat(indent) + t;
            } else if (t.startsWith("</")) {
                indent = Math.max(0, indent - 1);
                result += "\n" + tab.repeat(indent) + t;
            } else if (t.startsWith("<?") || t.startsWith("<!")) {
                result += "\n" + tab.repeat(indent) + t;
            } else if (t.startsWith("<") && t.endsWith("/>")) {
                result += "\n" + tab.repeat(indent) + t;
            } else if (t.startsWith("<")) {
                result += "\n" + tab.repeat(indent) + t;
                indent++;
            } else {
                result += "\n" + tab.repeat(indent) + t;
            }
        }
        return result.trim();
    }

    private xmlHighlight(xml: string): string {
        const pretty = this.xmlPrettyPrint(xml);
        const e = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
        return pretty.replace(/<!--[\s\S]*?-->|<[^>]*>|[^<]+/g, token => {
            if (token.startsWith("<!--"))
                return `<span class="xc">${e(token)}</span>`;
            if (token.startsWith("<")) {
                // Parse into components first so the attr regex doesn't run on span-wrapped output
                const m = token.match(/^(<\/?)([\w:.-]+)([\s\S]*?)(\/?>)$/);
                if (!m) return e(token);
                const [, open, name, attrs, close] = m;
                const attrHtml = attrs.replace(/\s+([\w:.-]+)(?:="([^"]*)")?/g, (_m, attr, val) =>
                    val !== undefined
                        ? ` <span class="xa">${e(attr)}</span><span class="xb">="</span><span class="xv">${e(val)}</span><span class="xb">"</span>`
                        : ` <span class="xa">${e(attr)}</span>`
                );
                return `<span class="xb">${e(open)}</span><span class="xt">${e(name)}</span>${attrHtml}<span class="xb">${e(close)}</span>`;
            }
            return e(token);
        });
    }

    // --- MML viewer & player ---

    private mmlHighlight(text: string): string {
        const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
        // Replace special chars before span injection so escaping works on raw text
        const safe = esc(text);
        // Match MML tokens in order: commands (T/O/L/V + digits), notes (A-G + optional sharp/len/dot),
        // rests (R + optional len/dot), octave shifts (<>), channel separator (,)
        const highlighted = safe.replace(
            /([TOLV]\d+|[A-G][+#\-]?\d*\.?|R\d*\.?|&lt;|&gt;|,)/gi,
            (m) => {
                const ch = m[0].toUpperCase();
                if ("TOLV".includes(ch))
                    return `<span style="color:var(--accent-cyan,#4dd9e4)">${m}</span>`;
                if ("ABCDEFG".includes(ch))
                    return `<span style="color:#ffd700">${m}</span>`;
                if (ch === "R")
                    return `<span style="color:var(--text-muted,#888)">${m}</span>`;
                if (m === "," || m === "&lt;" || m === "&gt;")
                    return `<span style="color:var(--accent-cyan,#4dd9e4)">${m}</span>`;
                return m;
            }
        );
        return `<pre style="margin:0;padding:8px 10px;flex:1;overflow:auto;white-space:pre-wrap;word-break:break-all;font-size:12px;line-height:1.7;box-sizing:border-box">${highlighted}</pre>`;
    }

    private mmlPlayerHtml(): string {
        return `<div id="mml-player" style="flex-shrink:0;padding:5px 8px;border-top:1px solid var(--border,#333);display:flex;gap:8px;align-items:center">
            <button id="mml-play-btn" style="padding:3px 13px;background:var(--accent-cyan,#4dd9e4);color:#000;border:none;border-radius:3px;cursor:pointer;font-size:12px;font-weight:600">&#9654; ${this.t("mml_play")}</button>
            <button id="mml-stop-btn" style="padding:3px 13px;background:var(--bg2,#1e2028);color:var(--text,#ccc);border:1px solid var(--border,#333);border-radius:3px;cursor:pointer;font-size:12px" disabled>&#9632; ${this.t("patcher_stop")}</button>
            <span id="mml-status" style="font-size:11px;color:var(--text-muted,#888)"></span>
        </div>`;
    }

    private initMmlPlayer(mml: string): void {
        const playBtn  = document.getElementById("mml-play-btn")  as HTMLButtonElement | null;
        const stopBtn  = document.getElementById("mml-stop-btn")  as HTMLButtonElement | null;
        const statusEl = document.getElementById("mml-status")    as HTMLElement | null;
        if (!playBtn || !stopBtn) return;

        const doStop = () => {
            this._mmlStopFlag = true;
            if (this._mmlAudioCtx) {
                this._mmlAudioCtx.close().catch(() => {});
                this._mmlAudioCtx = null;
            }
            playBtn.disabled = false;
            stopBtn.disabled = true;
            if (statusEl) statusEl.textContent = this.t("mml_stopped");
        };

        stopBtn.onclick = doStop;

        playBtn.onclick = () => {
            doStop();
            this._mmlStopFlag = false;
            playBtn.disabled = true;
            stopBtn.disabled = false;
            if (statusEl) statusEl.textContent = this.t("mml_playing");

            // Use only the first channel (before the first comma)
            const channel = mml.split(",")[0].replace(/\s+/g, "").toUpperCase();
            const events = this.parseMmlChannel(channel);
            if (events.length === 0) {
                if (statusEl) statusEl.textContent = this.t("mml_no_notes");
                playBtn.disabled = false;
                stopBtn.disabled = true;
                return;
            }

            const ctx = new AudioContext();
            this._mmlAudioCtx = ctx;
            const master = ctx.createGain();
            master.gain.value = 0.4;
            master.connect(ctx.destination);

            let t = ctx.currentTime + 0.05;
            for (const ev of events) {
                if (ev.freq > 0) {
                    const osc  = ctx.createOscillator();
                    const gain = ctx.createGain();
                    osc.connect(gain);
                    gain.connect(master);
                    osc.type = "sine";
                    osc.frequency.value = ev.freq;
                    const vol = ev.volume * 0.9 + 0.1;
                    gain.gain.setValueAtTime(vol, t);
                    gain.gain.exponentialRampToValueAtTime(0.0001, t + ev.dur * 0.88);
                    osc.start(t);
                    osc.stop(t + ev.dur);
                }
                t += ev.dur;
            }

            const totalMs = (t - ctx.currentTime) * 1000 + 150;
            setTimeout(() => {
                if (!this._mmlStopFlag && statusEl) statusEl.textContent = this.t("status_done");
                if (!this._mmlStopFlag) {
                    playBtn.disabled = false;
                    stopBtn.disabled = true;
                    this._mmlAudioCtx = null;
                }
            }, totalMs);
        };
    }

    private parseMmlChannel(mml: string): Array<{ freq: number; dur: number; volume: number }> {
        // semitone offset from C for each note letter
        const semi: Record<string, number> = { C:0, D:2, E:4, F:5, G:7, A:9, B:11 };
        let tempo  = 120;
        let octave = 4;
        let defLen = 4;     // quarter note
        let volume = 8;     // 0-15

        const events: Array<{ freq: number; dur: number; volume: number }> = [];
        let i = 0;

        const readNum = (): number | null => {
            let s = "";
            while (i < mml.length && mml[i] >= "0" && mml[i] <= "9") s += mml[i++];
            return s ? parseInt(s, 10) : null;
        };

        const noteSec = (len: number, dot: boolean) => {
            const base = (60 / tempo) * 4 / len;
            return dot ? base * 1.5 : base;
        };

        while (i < mml.length) {
            const ch = mml[i];

            if (ch === "T") {
                i++; const n = readNum(); if (n !== null && n > 0) tempo = n;
            } else if (ch === "O") {
                i++; const n = readNum(); if (n !== null) octave = Math.min(8, Math.max(1, n));
            } else if (ch === "L") {
                i++; const n = readNum(); if (n !== null && n > 0) defLen = n;
            } else if (ch === "V") {
                i++; const n = readNum(); if (n !== null) volume = Math.min(15, Math.max(0, n));
            } else if (ch === "<") {
                octave = Math.max(1, octave - 1); i++;
            } else if (ch === ">") {
                octave = Math.min(8, octave + 1); i++;
            } else if (ch in semi) {
                i++;
                let s = semi[ch];
                if (i < mml.length && (mml[i] === "+" || mml[i] === "#")) { s++; i++; }
                else if (i < mml.length && mml[i] === "-") { s--; i++; }
                const len = readNum() ?? defLen;
                const dot = i < mml.length && mml[i] === "."; if (dot) i++;
                const freq = 261.6256 * Math.pow(2, (s + (octave - 4) * 12) / 12);
                events.push({ freq, dur: noteSec(len, dot), volume: volume / 15 });
            } else if (ch === "R") {
                i++;
                const len = readNum() ?? defLen;
                const dot = i < mml.length && mml[i] === "."; if (dot) i++;
                events.push({ freq: 0, dur: noteSec(len, dot), volume: 0 });
            } else {
                i++; // skip unknown chars (&, ;, N, etc.)
            }
        }

        return events;
    }

    private async fetchPreview(entry: AggregateEntry): Promise<PreviewData> {
        const key = this.previewKey(entry);
        const cached = this.previewCache.get(key);
        if (cached) return cached;
        const entryKey = (entry.salt_used === "N/A" || entry.salt_used === "Search/Default" || entry.salt_used === "UNENCRYPTED") ? null : entry.salt_used;
        const entriesKey = (entry.entries_salt_used === "N/A" || entry.entries_salt_used === "Search/Default" || entry.entries_salt_used === "UNENCRYPTED") ? null : entry.entries_salt_used;
        const prev = await invoke("get_preview_ext", {
            archivePath: entry.source_archive,
            entryName: entry.name,
            key: entryKey,
            entriesKey,
            iv0: entry.iv0,
            hOff: entry.h_off,
            mode: entry.mode
        }) as PreviewData;
        this.previewCache.set(key, prev);
        return prev;
    }

    private async entryBytes(e: AggregateEntry): Promise<Uint8Array> {
        const clean = (k: string) => (k === "N/A" || k === "Search/Default" || k === "UNENCRYPTED") ? null : k;
        const buf = await invoke<ArrayBuffer>("get_entry_bytes", {
            archivePath: e.source_archive,
            entryName: e.name,
            key: clean(e.salt_used),
            entriesKey: clean(e.entries_salt_used),
            iv0: e.iv0,
            hOff: e.h_off,
            mode: e.mode,
        });
        return new Uint8Array(buf);
    }

    /** Full bytes of the file a preview was built from: an archive entry or a loose file. */
    private async sourceBytes(src: PreviewSource): Promise<Uint8Array> {
        if (src.entry) return this.entryBytes(src.entry);
        if (src.loosePath) return new Uint8Array(await invoke<ArrayBuffer>("read_loose_bytes", { path: src.loosePath }));
        throw new Error("nothing selected");
    }

    /** Finds `<name>.dds` in the loaded archives, or near the opened loose model. */
    private async textureBytes(name: string, src: PreviewSource): Promise<Uint8Array | null> {
        const want = `${name.toLowerCase()}.dds`;
        if (src.entry) {
            const index = this.textureIndexFor();
            const hits = index.get(want);
            if (!hits?.length) return null;
            // Same archive as the model first, otherwise the newest copy (archives load oldest first).
            const hit = hits.find(e => e.source_archive === src.entry!.source_archive) ?? hits[hits.length - 1];
            return this.entryBytes(hit);
        }
        if (src.loosePath) {
            const path = await invoke<string | null>("find_loose_texture", { modelPath: src.loosePath, texture: name });
            return path ? new Uint8Array(await invoke<ArrayBuffer>("read_loose_bytes", { path })) : null;
        }
        return null;
    }

    private async fileBytes(name: string, src: PreviewSource): Promise<Uint8Array | null> {
        const want = name.toLowerCase();
        if (src.entry) {
            const hits = this.loadedEntries.filter(e => e.name.toLowerCase() === want || e.name.toLowerCase().endsWith(`/${want}`) || e.name.toLowerCase().endsWith(`\\${want}`));
            if (!hits?.length) return null;
            const hit = hits.find(e => e.source_archive === src.entry!.source_archive) ?? hits[hits.length - 1];
            return this.entryBytes(hit);
        }
        if (src.loosePath) {
            const path = await invoke<string | null>("find_loose_texture", { modelPath: src.loosePath, texture: name });
            return path ? new Uint8Array(await invoke<ArrayBuffer>("read_loose_bytes", { path })) : null;
        }
        return null;
    }

    /** Lower-case `.dds` file name → entries, rebuilt when the loaded entry list changes. */
    private textureIndexFor(): Map<string, AggregateEntry[]> {
        if (this.textureIndex && this.textureIndexSource === this.loadedEntries) return this.textureIndex;
        const index = new Map<string, AggregateEntry[]>();
        for (const e of this.loadedEntries) {
            const base = e.name.toLowerCase().split(/[\\/¥₩]/).pop() || "";
            if (!base.endsWith(".dds")) continue;
            const list = index.get(base);
            if (list) list.push(e); else index.set(base, [e]);
        }
        this.textureIndex = index;
        this.textureIndexSource = this.loadedEntries;
        return index;
    }

    /** Mounts the ported website viewer for pmg/gm/eff; false (after logging) when it can't. */
    private async mount3d(gen: number, kind: "pmg" | "gm" | "eff", prev: PreviewData, src: PreviewSource): Promise<boolean> {
        if (!isTauri()) return false; // the WebUI has no raw-bytes endpoint; use the Rust-parsed preview
        const cont = document.getElementById("three-viewport")!;
        const infoEl = document.getElementById("pmg-info")!;
        try {
            const [bytes, panel, { parseCssColor }] = await Promise.all([
                this.sourceBytes(src),
                import("./preview3d/panel"),
                import("./pmgLoader"),
            ]);
            if (gen !== this.previewGen) return false;
            // The preview tab must be visible before the viewer measures its container.
            document.getElementById("preview-3d")!.classList.add("active");
            infoEl.style.color = "";
            const css = getComputedStyle(document.documentElement);
            const hex = (v: string, d: number) => parseCssColor(css.getPropertyValue(v).trim()) ?? d;
            let mounted: Mounted3d;
            const tr = (key: string, args: string[] = []) => this.t(key, args);
            if (kind === "pmg") {
                mounted = panel.mountPmg({
                    container: cont,
                    t: tr,
                    overlay: document.getElementById("preview-3d")!,
                    name: prev.name.split(/[\\/]/).pop() || prev.name,
                    bytes,
                    accent: hex("--accent-cyan", 0x00d2ff),
                    background: hex("--bg-surface", 0x0d0d1a),
                    textureBytes: n => this.textureBytes(n, src),
                    fileBytes: n => this.fileBytes(n, src),
                    textureScope: src.entry?.source_archive ?? src.loosePath ?? "",
                    assets: src.entry ? this.assetHost() : undefined,
                    entry: src.entry,
                    save: (name, data) => this.save3dExport(name, data),
                    status: t => { if (gen === this.previewGen) infoEl.textContent = t; },
                });
            } else if (kind === "gm") {
                mounted = panel.mountGm({ container: cont, bytes, t: tr });
            } else {
                const xml = bytes[0] === 0xff && bytes[1] === 0xfe
                    ? new TextDecoder("utf-16le").decode(bytes.subarray(2))
                    : new TextDecoder("utf-8").decode(bytes);
                mounted = panel.mountEffect({ container: cont, xml, t: tr });
            }
            if (gen !== this.previewGen) { mounted.dispose(); return false; }
            this.viewer3d = mounted;
            (window as any).__threeResizeFn = () => this.viewer3d?.resize();
            if (kind !== "pmg") infoEl.textContent = mounted.summary;
            this.log(`[3D] ${prev.name}  ·  ${mounted.summary}`);
            return true;
        } catch (err) {
            if (gen === this.previewGen) document.getElementById("preview-3d")!.classList.remove("active");
            this.log(`[3D] ${prev.name}: ${err}`, "warn");
            return false;
        }
    }

    /** Archive access for the item lookup and region previews (preview3d/worldData). */
    private assetHost(): AssetHost {
        return {
            entries: () => this.loadedEntries,
            bytes: e => this.entryBytes(e as AggregateEntry),
            openEntry: e => { void this.previewAssetEntry(e as AggregateEntry); },
            textureBytes: (name, near) => this.textureBytes(name, near ? { entry: near as AggregateEntry } : {}),
            fileBytes: (name, near) => this.fileBytes(name, near ? { entry: near as AggregateEntry } : {}),
            log: (msg, level) => this.log(msg, level),
            language: () => this.config.locale || "en",
        };
    }

    /** Previews an entry opened from the item search or a region view. */
    private async previewAssetEntry(e: AggregateEntry): Promise<void> {
        this.selectedEntry = e;
        const req = ++this.selectGen;
        try {
            const prev = await this.fetchPreview(e);
            if (req !== this.selectGen) return;
            await this.applyPreviewToPanel(prev, { entry: e });
        } catch (err) {
            if (req === this.selectGen) this.log(this.t("preview_error", [String(err)]), "error");
        }
    }

    /** Map / world view for a .rgn or .area archive entry; false when it can't be shown. */
    private async mountRegionPreview(gen: number, prev: PreviewData, src: PreviewSource): Promise<boolean> {
        if (!isTauri() || !src.entry) return false;
        const cont = document.getElementById("three-viewport")!;
        const infoEl = document.getElementById("pmg-info")!;
        const overlay = document.getElementById("preview-3d")!;
        try {
            const [{ mountRegion }, { parseCssColor }] = await Promise.all([import("./preview3d/worldPanel"), import("./pmgLoader")]);
            if (gen !== this.previewGen) return false;
            overlay.classList.add("active");
            infoEl.style.color = "";
            const css = getComputedStyle(document.documentElement);
            const hex = (v: string, d: number) => parseCssColor(css.getPropertyValue(v).trim()) ?? d;
            const mounted = await mountRegion({
                container: cont,
                overlay,
                t: (key, args = []) => this.t(key, args),
                assets: this.assetHost(),
                entry: src.entry,
                accent: hex("--accent-cyan", 0x00d2ff),
                background: hex("--bg-surface", 0x0d0d1a),
                status: text => { if (gen === this.previewGen) infoEl.textContent = text; },
                current: () => gen === this.previewGen,
            });
            if (!mounted) return false;
            if (gen !== this.previewGen) { mounted.dispose(); return false; }
            this.viewer3d = mounted;
            (window as any).__threeResizeFn = () => this.viewer3d?.resize();
            this.log(`[Map] ${prev.name}  ·  ${mounted.summary}`);
            return true;
        } catch (err) {
            if (gen === this.previewGen) overlay.classList.remove("active");
            this.log(`[Map] ${prev.name}: ${err}`, "warn");
            return false;
        }
    }

    private async save3dExport(defaultName: string, data: Uint8Array | string): Promise<void> {
        try {
            const out = await save({ defaultPath: defaultName });
            if (!out) return;
            if (typeof data === "string") await writeTextFile(out, data); else await writeFile(out, data);
            this.log(`[3D] ${this.t("log_3d_exported", [out])}`, "success");
        } catch (e) {
            this.log(`[3D] ${this.t("log_3d_export_failed", [String(e)])}`, "error");
        }
    }

    private async applyPreviewToPanel(prev: PreviewData, src: PreviewSource = {}): Promise<void> {
        const visual = document.getElementById("preview-visual")!;
        const hex = document.getElementById("preview-hex")!;
        const details = document.getElementById("preview-details")!;
        const audio = document.getElementById("preview-audio")!;
        const threed = document.getElementById("preview-3d")!;

        if (this.pmgViewer) { this.pmgViewer.dispose(); this.pmgViewer = undefined; (window as any).__threeResizeFn = undefined; }
        if (this.viewer3d) { this.viewer3d.dispose(); this.viewer3d = undefined; (window as any).__threeResizeFn = undefined; }
        const gen = ++this.previewGen;
        this._mmlStopFlag = true;
        if (this._mmlAudioCtx) { this._mmlAudioCtx.close().catch(() => {}); this._mmlAudioCtx = null; }
        [visual, hex, details, audio, threed].forEach(el => el.classList.remove("active"));

        let activeContainer = "preview-visual";
        const ext = prev.name.toLowerCase().split('.').pop() || "";

        if (prev.file_type === "error") {
            visual.textContent = prev.content_text || this.t("preview_image_decode_failed");
            visual.className = "preview-tab-content active";
        } else if (prev.file_type === "image" && prev.content_image) {
            visual.innerHTML = `<img src="data:image/png;base64,${prev.content_image}" style="width:100%; height:100%; object-fit:contain; display:block;" />`;
            visual.className = "preview-tab-content active";
        } else if (prev.file_type === "audio") {
            audio.classList.add("active");
            activeContainer = "preview-audio";
            visual.textContent = this.t("preview_no_visual");
            visual.className = "preview-tab-content";
            const fnameEl = document.getElementById("audio-filename")!;
            const audioElem = document.getElementById("audio-elem") as HTMLAudioElement;
            const msgEl = document.getElementById("audio-error-msg")!;
            if (this._audioBlobUrl) { URL.revokeObjectURL(this._audioBlobUrl); this._audioBlobUrl = ""; }
            if (prev.raw_bytes.length === 0 && prev.content_text) {
                fnameEl.textContent = prev.name;
                audioElem.src = "";
                audioElem.removeAttribute("src");
                if (msgEl) msgEl.textContent = "";
                this.log(`[Audio] ${prev.name}: ${prev.content_text}`, "warn");
            } else {
                const mimeMap: Record<string, string> = { wav: "audio/wav", mp3: "audio/mpeg", ogg: "audio/ogg", nxa: "audio/ogg" };
                const mimeType = mimeMap[ext] || "audio/wav";
                const blob = new Blob([new Uint8Array(prev.raw_bytes)], { type: mimeType });
                this._audioBlobUrl = URL.createObjectURL(blob);
                audioElem.src = this._audioBlobUrl;
                fnameEl.textContent = prev.truncated
                    ? `${prev.name}  [${this.t("preview_audio_truncated", [(prev.full_preview_size / 1048576).toFixed(1)])}]`
                    : prev.name;
                if (msgEl) msgEl.textContent = "";
                if (this.config.audio_autoplay) audioElem.play().catch(() => {});
            }
        } else if (ext === "pmg" && await this.mount3d(gen, "pmg", prev, src)) {
            threed.classList.add("active");
            activeContainer = "preview-3d";
            visual.textContent = this.t("preview_no_visual");
            visual.className = "preview-tab-content";
        } else if (gen !== this.previewGen) {
            return;
        } else if ((ext === "gm" || ext === "eff") && await this.mount3d(gen, ext, prev, src)) {
            threed.classList.add("active");
            activeContainer = "preview-3d";
            if (ext === "gm") {
                visual.textContent = this.t("preview_no_visual");
                visual.className = "preview-tab-content";
            } else {
                visual.className = "preview-tab-content xml-view";
                visual.innerHTML = this.xmlHighlight(prev.content_text || "");
            }
        } else if (gen !== this.previewGen) {
            return;
        } else if (ext === "pmg") {
            // Website-style parse failed; fall back to the Rust-parsed single mesh.
            threed.classList.add("active");
            activeContainer = "preview-3d";
            const cont = document.getElementById("three-viewport")!;
            const infoEl = document.getElementById("pmg-info")!;
            const { createPMGViewer } = await import("./pmgLoader");
            this.pmgViewer = createPMGViewer(cont, prev.pmg_geometry);
            (window as any).__threeResizeFn = () => this.pmgViewer?.resize();
            if (prev.pmg_geometry) {
                const g = prev.pmg_geometry;
                this.log(`[PMG] ${g.mesh_name || prev.name}  ·  ${this.t("preview_pmg_counts", [String(g.vertex_count), String(g.face_count)])}`);
                infoEl.textContent = "";
            } else {
                this.log(`[PMG] ${prev.name}  ·  ${this.t("preview_pmg_no_geometry")}`);
                infoEl.textContent = this.t("preview_pmg_no_geometry");
                infoEl.style.color = "var(--text-muted)";
            }
            visual.textContent = this.t("preview_no_visual");
            visual.className = "preview-tab-content";
        } else if ((ext === "rgn" || ext === "area") && await this.mountRegionPreview(gen, prev, src)) {
            threed.classList.add("active");
            activeContainer = "preview-3d";
            visual.textContent = this.t("preview_no_visual");
            visual.className = "preview-tab-content";
        } else if (gen !== this.previewGen) {
            return;
        } else if (prev.file_type === "rgn" || ext === "rgn") {
            // .rgn terrain heightmap canvas renderer
            visual.className = "preview-tab-content active";
            visual.innerHTML = `<div style="padding:12px;box-sizing:border-box;height:100%;overflow:auto;display:flex;flex-direction:column;align-items:center;gap:8px">
                <canvas id="rgn-canvas" style="border:1px solid var(--border,#333);image-rendering:pixelated;max-width:100%"></canvas>
                <div id="rgn-info" style="font-size:11px;color:var(--text-muted,#888);font-family:monospace;text-align:center;padding:0 8px"></div>
            </div>`;
            const rgnCanvas = document.getElementById("rgn-canvas") as HTMLCanvasElement;
            const rgnInfo   = document.getElementById("rgn-info")!;

            if (prev.rgn_data) {
                const { width, height, heights, version, region_id, area_count } = prev.rgn_data;

                // Scale down to max 512×512 for display
                const MAX_DIM = 512;
                const scale = Math.max(1, Math.ceil(Math.max(width, height) / MAX_DIM));
                const dw = Math.ceil(width / scale);
                const dh = Math.ceil(height / scale);

                rgnCanvas.width  = dw;
                rgnCanvas.height = dh;

                const ctx = rgnCanvas.getContext("2d")!;
                const img = ctx.createImageData(dw, dh);
                const d   = img.data;

                for (let py = 0; py < dh; py++) {
                    for (let px = 0; px < dw; px++) {
                        // Sample from source at nearest pixel
                        const sx = Math.min(Math.round(px * scale), width - 1);
                        const sy = Math.min(Math.round(py * scale), height - 1);
                        const v  = Math.round(heights[sy * width + sx] * 255);
                        const i  = (py * dw + px) * 4;
                        d[i] = v; d[i+1] = v; d[i+2] = v; d[i+3] = 255;
                    }
                }
                ctx.putImageData(img, 0, 0);

                const rgnSummary = this.t("preview_rgn_summary", [String(version), String(region_id), String(area_count), `${width}×${height}`]);
                this.log(`[RGN] ${prev.name}  ·  ${rgnSummary}`);
                rgnInfo.textContent = `${rgnSummary} ${this.t("preview_rgn_displayed", [`${dw}×${dh}`])}`;
            } else {
                // Parse failed or file is too small – show a placeholder
                rgnCanvas.width  = 256;
                rgnCanvas.height = 256;
                const ctx = rgnCanvas.getContext("2d")!;
                ctx.fillStyle = "#0f172a";
                ctx.fillRect(0, 0, 256, 256);
                ctx.fillStyle = "#555";
                ctx.font = "13px monospace";
                ctx.textAlign = "center";
                ctx.fillText(prev.content_text || this.t("preview_rgn_parse_failed"), 128, 128);
                rgnInfo.textContent = prev.content_text || this.t("preview_rgn_parse_failed_hint");
                this.log(`[RGN] ${prev.name}: ${prev.content_text || this.t("preview_rgn_parse_failed")}`, "warn");
            }
        } else if (ext === "ttf" || ext === "otf" || ext === "woff" || ext === "woff2") {
            const fontFamily = `PreviewFont_${Date.now()}`;
            const buffer = new Uint8Array(prev.raw_bytes).buffer;
            try {
                const fontFace = new FontFace(fontFamily, buffer);
                await fontFace.load();
                (document as any).fonts.add(fontFace);
                const sample = this.t("preview_font_sample");
                visual.className = "preview-tab-content active";
                visual.innerHTML = `<div style="padding:16px;overflow:auto;height:100%;box-sizing:border-box">
                    <div style="font-size:11px;opacity:0.5;margin-bottom:12px;font-family:monospace">${prev.name} &mdash; ${(prev.size/1024).toFixed(1)} KB</div>
                    <div style="font-size:30px;line-height:1.4;font-family:'${fontFamily}',sans-serif;white-space:pre-wrap;margin-bottom:20px">${sample.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/\n/g,"<br>")}</div>
                    <div style="margin-top:8px">${[8,12,16,20,24,32,48].map(sz => `<div style="margin-bottom:6px;font-size:${sz}px;font-family:'${fontFamily}',sans-serif">${sz}px &mdash; ${sample.split("\n")[0].replace(/&/g,"&amp;").replace(/</g,"&lt;")} 0123456789</div>`).join("")}</div>
                </div>`;
            } catch (_) {
                visual.textContent = this.t("preview_no_visual");
                visual.className = "preview-tab-content";
                hex.classList.add("active");
                activeContainer = "preview-hex";
            }
        } else if (ext === "area") {
            visual.className = "preview-tab-content active";
            visual.innerHTML = `<div style="padding:12px;box-sizing:border-box;height:100%;overflow:auto;display:flex;flex-direction:column;align-items:center;gap:8px">
                <canvas id="area-canvas" width="512" height="512" style="border:1px solid var(--border,#333);image-rendering:pixelated;max-width:100%;background:#0f172a"></canvas>
                <div id="area-info" style="font-size:11px;color:var(--text-muted,#888);font-family:monospace;text-align:center;padding:0 8px"></div>
            </div>`;
            const areaCanvas = document.getElementById("area-canvas") as HTMLCanvasElement;
            const areaInfo   = document.getElementById("area-info")!;
            const ctx = areaCanvas.getContext("2d")!;
            // Background
            ctx.fillStyle = "#0f172a";
            ctx.fillRect(0, 0, 512, 512);
            if (prev.raw_bytes.length === 0) {
                ctx.fillStyle = "#555";
                ctx.font = "13px monospace";
                ctx.textAlign = "center";
                ctx.fillText(this.t("preview_area_empty"), 256, 256);
                areaInfo.textContent = this.t("unit_bytes", ["0"]);
            } else {
                type AreaProp = { id: number; x: number; y: number; z: number };
                type AreaResult = { props: AreaProp[]; format: string };
                let areaResult: AreaResult | null = null;
                try {
                    areaResult = await invoke("parse_area", { bytes: prev.raw_bytes }) as AreaResult;
                } catch (_) { /* parse_area returns Err → caught below */ }

                if (areaResult && areaResult.props.length > 0) {
                    const props = areaResult.props;
                    // Find bounding box using X and Z (horizontal axes in Mabinogi)
                    let minX = Infinity, maxX = -Infinity, minZ = Infinity, maxZ = -Infinity;
                    for (const p of props) {
                        if (p.x < minX) minX = p.x; if (p.x > maxX) maxX = p.x;
                        if (p.z < minZ) minZ = p.z; if (p.z > maxZ) maxZ = p.z;
                    }
                    const pad   = 20;
                    const W     = 512 - pad * 2;
                    const H     = 512 - pad * 2;
                    const rangeX = maxX - minX || 1;
                    const rangeZ = maxZ - minZ || 1;
                    // Prop color by ID century (IDs in same hundred share a color — rough type grouping)
                    const PALETTE = ["#4ade80","#60a5fa","#fbbf24","#f87171","#c084fc","#34d399","#fb923c","#94a3b8"];
                    for (const p of props) {
                        const cx = Math.round(pad + ((p.x - minX) / rangeX) * W);
                        const cy = Math.round(pad + ((p.z - minZ) / rangeZ) * H);
                        ctx.fillStyle = PALETTE[Math.floor(p.id / 100) % PALETTE.length];
                        ctx.fillRect(cx - 1, cy - 1, 2, 2);
                    }
                    // Axis labels
                    ctx.fillStyle = "rgba(255,255,255,0.25)";
                    ctx.font = "10px monospace";
                    ctx.textAlign = "left";
                    ctx.fillText(`X ${minX.toFixed(0)}`, 2, 510);
                    ctx.textAlign = "right";
                    ctx.fillText(`${maxX.toFixed(0)}`, 510, 510);
                    ctx.textAlign = "left";
                    ctx.fillText(`Z ${minZ.toFixed(0)}`, 2, 12);
                    ctx.textAlign = "right";
                    ctx.fillText(`${maxZ.toFixed(0)}`, 510, 12);
                    areaInfo.textContent = `${this.t("preview_area_props", [props.length.toLocaleString()])}  ·  X ${minX.toFixed(0)}–${maxX.toFixed(0)}  Z ${minZ.toFixed(0)}–${maxZ.toFixed(0)}  ·  ${this.t("preview_area_format", [areaResult.format])}`;
                    if (prev.truncated) {
                        areaInfo.textContent += `  ·  (${this.t("preview_first_kb_of", [(prev.raw_bytes.length/1024).toFixed(0), (prev.full_preview_size/1024).toFixed(0)])})`;
                    }
                } else {
                    // Fallback: unknown format — show message + hex dump of first 32 bytes
                    ctx.fillStyle = "#4a5568";
                    ctx.font = "14px monospace";
                    ctx.textAlign = "center";
                    ctx.fillText(this.t("preview_area_unknown"), 256, 230);
                    const hexPeek = Array.from(prev.raw_bytes.slice(0, 32))
                        .map((b: number) => b.toString(16).padStart(2, "0").toUpperCase()).join(" ");
                    ctx.fillStyle = "#718096";
                    ctx.font = "10px monospace";
                    const words = hexPeek.match(/.{1,24}/g) || [];
                    words.forEach((w, i) => ctx.fillText(w, 256, 258 + i * 14));
                    areaInfo.textContent = `${this.t("unit_bytes", [prev.raw_bytes.length.toLocaleString()])}  ·  ${this.t("preview_area_no_props")}`;
                }
            }
        } else if (prev.file_type === "set") {
            visual.className = "preview-tab-content active";
            let headerHtml = "";
            try {
                const h = await invoke<{ magic: string; version: number; bone_count: number; frame_count: number; duration_ms: number; is_xml: boolean }>(
                    "parse_set_header", { bytes: prev.raw_bytes }
                );
                if (h.is_xml) {
                    // XML-format .set: decode bytes as text and show with highlighting
                    const xmlText = new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(prev.raw_bytes));
                    visual.className = "preview-tab-content active xml-view";
                    visual.innerHTML = this.xmlHighlight(xmlText);
                    headerHtml = ""; // handled above
                } else {
                    headerHtml = `
                        <p style="margin:0 0 10px;color:var(--accent-cyan,#00d4ff);font-weight:600">
                            ${this.t("preview_set_summary", [String(h.frame_count), String(h.bone_count), String(h.duration_ms)])}
                        </p>
                        <table class="details-table" style="margin-bottom:18px"><tbody>
                            <tr><th>${this.t("preview_set_magic")}</th><td class="mono">${h.magic}</td></tr>
                            <tr><th>${this.t("preview_set_version")}</th><td>${h.version}</td></tr>
                            <tr><th>${this.t("preview_set_bone_count")}</th><td>${h.bone_count}</td></tr>
                            <tr><th>${this.t("preview_set_frame_count")}</th><td>${h.frame_count}</td></tr>
                            <tr><th>${this.t("preview_set_duration")}</th><td>${h.duration_ms} ms</td></tr>
                        </tbody></table>`;
                }
            } catch (_) {
                headerHtml = `<p style="color:var(--text-muted,#718096);margin:0 0 12px">${this.t("preview_set_unknown")}</p>`;
            }
            if (headerHtml) {
                // Binary .set: show header table + hex dump of first 128 bytes
                const hexBytes = prev.raw_bytes.slice(0, 128);
                const hexStr = hexBytes.map((b: number) => b.toString(16).padStart(2, "0").toUpperCase()).join(" ");
                visual.innerHTML = `<div style="padding:16px;font-family:monospace;overflow:auto;height:100%;box-sizing:border-box">
                    <div style="font-size:11px;opacity:0.5;margin-bottom:14px">${prev.name} &mdash; ${this.t("unit_bytes", [prev.full_preview_size.toLocaleString()])}</div>
                    ${headerHtml}
                    <div style="font-size:10px;opacity:0.5;margin-bottom:6px">${this.t("preview_first_bytes_hex", [String(Math.min(128, prev.raw_bytes.length))])}</div>
                    <pre style="white-space:pre-wrap;font-size:11px;line-height:1.7;word-break:break-all;opacity:0.75;margin:0">${hexStr}</pre>
                </div>`;
            }
        } else if (ext === "anievent") {
            visual.className = "preview-tab-content active";
            visual.innerHTML = `<div style="padding:12px;box-sizing:border-box;height:100%;overflow:auto;display:flex;flex-direction:column;gap:8px">
                <canvas id="anievent-canvas" width="512" height="80" style="border:1px solid var(--border,#333);max-width:100%;background:#0f172a;display:block"></canvas>
                <div id="anievent-legend" style="font-size:11px;color:var(--text-muted,#888);font-family:monospace;line-height:1.6"></div>
                <div id="anievent-info" style="font-size:11px;color:var(--text-muted,#888);font-family:monospace"></div>
                <div id="anievent-table-wrap" style="overflow:auto;flex:1;min-height:0"></div>
            </div>`;
            const aniCanvas = document.getElementById("anievent-canvas") as HTMLCanvasElement;
            const aniLegend = document.getElementById("anievent-legend")!;
            const aniInfo   = document.getElementById("anievent-info")!;
            const aniTable  = document.getElementById("anievent-table-wrap")!;
            const actx = aniCanvas.getContext("2d")!;
            actx.fillStyle = "#0f172a";
            actx.fillRect(0, 0, 512, 80);
            if (prev.raw_bytes.length === 0) {
                actx.fillStyle = "#4a5568";
                actx.font = "13px monospace";
                actx.textAlign = "center";
                actx.fillText(this.t("preview_anievent_empty"), 256, 45);
                aniInfo.textContent = this.t("unit_bytes", ["0"]);
            } else {
                type AniEvt = { frame: number; event_type: string; anim_name: string; params: string };
                type AnieventResult = { set_name: string; animation_count: number; event_count: number; events: AniEvt[] };
                let aniResult: AnieventResult | null = null;
                try {
                    aniResult = await invoke("parse_anievent", { bytes: prev.raw_bytes }) as AnieventResult;
                } catch (_) { /* parse_anievent returned Err */ }

                if (aniResult && aniResult.events.length > 0) {
                    const evts = aniResult.events;
                    const maxFrame = evts.reduce((m, e) => Math.max(m, e.frame), 0) || 1;

                    const TYPE_COLORS: Record<string, string> = {
                        sound: "#60a5fa", widesound: "#3b82f6",
                        effect: "#a78bfa", effectoff: "#7c3aed", skilleffect: "#c084fc",
                        hit: "#f87171", blowaway: "#ef4444",
                        face: "#4ade80", hand: "#86efac",
                        footstep: "#fbbf24", lookat: "#fb923c",
                        jump: "#f9a8d4", vibrate: "#e2e8f0",
                        quake: "#94a3b8", myquake: "#94a3b8",
                        equipment: "#34d399", linkframework: "#2dd4bf",
                        generic: "#94a3b8", say: "#fdba74",
                        changedir: "#a3e635", changealpha: "#67e8f9",
                    };
                    const getAniColor = (t: string) => TYPE_COLORS[t.toLowerCase()] ?? "#94a3b8";

                    // Draw timeline axis
                    const PAD = 16, CW = 512, CH = 80;
                    const W = CW - PAD * 2;
                    const Y_TOP = 14, Y_BOT = CH - 14, Y_MID = (Y_TOP + Y_BOT) / 2;
                    actx.strokeStyle = "#334155";
                    actx.lineWidth = 1;
                    actx.beginPath();
                    actx.moveTo(PAD, Y_MID);
                    actx.lineTo(PAD + W, Y_MID);
                    actx.stroke();

                    // Draw event ticks
                    for (const ev of evts) {
                        const x = Math.round(PAD + (ev.frame / maxFrame) * W);
                        actx.strokeStyle = getAniColor(ev.event_type);
                        actx.lineWidth = 1.5;
                        actx.beginPath();
                        actx.moveTo(x, Y_TOP + 2);
                        actx.lineTo(x, Y_BOT - 2);
                        actx.stroke();
                    }

                    // Frame labels
                    actx.fillStyle = "rgba(255,255,255,0.3)";
                    actx.font = "10px monospace";
                    actx.textAlign = "left";
                    actx.fillText("0", PAD, CH - 2);
                    actx.textAlign = "right";
                    actx.fillText(String(maxFrame), PAD + W, CH - 2);

                    // Legend
                    const seenTypes = [...new Set(evts.map(e => e.event_type.toLowerCase()))].slice(0, 12);
                    aniLegend.innerHTML = seenTypes.map(t =>
                        `<span style="display:inline-flex;align-items:center;gap:3px;margin-right:10px">` +
                        `<span style="display:inline-block;width:10px;height:3px;background:${getAniColor(t)};border-radius:1px"></span>${t}</span>`
                    ).join("") + `&nbsp;&middot;&nbsp;<span style="opacity:0.45;font-size:10px">${this.t("preview_anievent_legend")}</span>`;

                    // Info line
                    const truncNote = prev.truncated
                        ? `  ·  ${this.t("preview_first_kb_of", [String(Math.round(prev.raw_bytes.length / 1024)), String(Math.round(prev.full_preview_size / 1024))])}`
                        : "";
                    aniInfo.textContent = (aniResult.set_name ? `${this.t("preview_anievent_set", [aniResult.set_name])}  ·  ` : "") +
                        this.t("preview_anievent_summary", [String(aniResult.animation_count), String(aniResult.events.length), String(maxFrame)]) + truncNote;

                    // Table
                    const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
                    aniTable.innerHTML = `<table style="width:100%;border-collapse:collapse;font-family:monospace;font-size:11px">
                        <thead><tr style="background:var(--bg-panel,#1e293b)">
                            <th style="text-align:left;padding:3px 8px;color:var(--text-muted,#888);font-weight:normal;border-bottom:1px solid var(--border,#334155)">${this.t("preview_col_frame")}</th>
                            <th style="text-align:left;padding:3px 8px;color:var(--text-muted,#888);font-weight:normal;border-bottom:1px solid var(--border,#334155)">${this.t("preview_col_type")}</th>
                            <th style="text-align:left;padding:3px 8px;color:var(--text-muted,#888);font-weight:normal;border-bottom:1px solid var(--border,#334155)">${this.t("preview_col_animation")}</th>
                            <th style="text-align:left;padding:3px 8px;color:var(--text-muted,#888);font-weight:normal;border-bottom:1px solid var(--border,#334155)">${this.t("preview_col_params")}</th>
                        </tr></thead>
                        <tbody>${evts.slice(0, 500).map(e =>
                            `<tr><td style="padding:2px 8px;color:var(--text,#e2e8f0)">${e.frame}</td>` +
                            `<td style="padding:2px 8px;color:${getAniColor(e.event_type)}">${esc(e.event_type)}</td>` +
                            `<td style="padding:2px 8px;color:var(--text-muted,#888)">${esc(e.anim_name)}</td>` +
                            `<td style="padding:2px 8px;color:var(--text-muted,#888)">${esc(e.params)}</td></tr>`
                        ).join("")}</tbody>
                    </table>${evts.length > 500
                        ? `<div style="padding:6px 8px;font-size:11px;color:var(--text-muted,#888);font-family:monospace">… ${this.t("preview_more_rows", [String(evts.length - 500)])}</div>`
                        : ""}`;
                } else {
                    // Fallback: show message on canvas
                    actx.fillStyle = "#4a5568";
                    actx.font = "13px monospace";
                    actx.textAlign = "center";
                    actx.fillText(this.t("preview_anievent_parse_failed"), 256, 36);
                    const hexPeek = Array.from(prev.raw_bytes.slice(0, 48))
                        .map((b: number) => b.toString(16).padStart(2, "0").toUpperCase()).join(" ");
                    actx.fillStyle = "#64748b";
                    actx.font = "9px monospace";
                    (hexPeek.match(/.{1,24}/g) ?? []).forEach((w, i) => actx.fillText(w, 256, 52 + i * 12));
                    aniInfo.textContent = `${this.t("unit_bytes", [prev.raw_bytes.length.toLocaleString()])}  ·  ${this.t("preview_anievent_no_events")}`;
                }
            }
        } else if (prev.file_type === "mml") {
            visual.className = "preview-tab-content active";
            visual.style.cssText = "display:flex;flex-direction:column;overflow:hidden;padding:0";
            const mmlText = prev.content_text || "";
            visual.innerHTML = this.mmlHighlight(mmlText) + this.mmlPlayerHtml();
            this.initMmlPlayer(mmlText);
        } else if (prev.content_text) {
            const isXml = ext === "xml" || ext === "csh" || ext === "rgn" || ext === "compiled";
            if (isXml) {
                visual.className = "preview-tab-content active xml-view";
                visual.innerHTML = this.xmlHighlight(prev.content_text);
                if (src.entry && isTauri() && /(^|[\\/])itemdb[^\\/]*\.xml$/i.test(prev.name)) {
                    // Item search over the open itemdb, opening an item's models.
                    import("./preview3d/itemPanel").then(({ attachItemPanel }) => {
                        if (gen === this.previewGen) attachItemPanel({ parent: visual, host: this.assetHost(), t: (k, a = []) => this.t(k, a), near: src.entry, floating: false });
                    });
                }
            } else {
                visual.className = "preview-tab-content active";
                visual.textContent = prev.content_text;
            }
        } else {
            hex.classList.add("active");
            activeContainer = "preview-hex";
            visual.textContent = this.t("preview_no_visual");
            visual.className = "preview-tab-content";
        }

        this._activePreviewContainer = activeContainer;
        const ptab = activeContainer.replace("preview-", "");
        const activeTabBtn = document.querySelector(`.preview-tab-btn[data-ptab="${ptab}"]`) as HTMLElement;
        if (activeTabBtn) activeTabBtn.click();

        const hexDump = prev.raw_bytes.map(b => b.toString(16).padStart(2, "0").toUpperCase()).join(" ");
        if (prev.truncated) {
            const kb = Math.round(prev.full_preview_size / 1024);
            hex.textContent = `[ ${this.t("preview_hex_truncated", [String(prev.raw_bytes.length), prev.full_preview_size.toLocaleString(), String(kb)])} ]\n\n${hexDump}`;
        } else if (prev.full_preview_size === 0 && prev.size === 0) {
            hex.textContent = `[ ${this.t("preview_empty_file")} ]`;
        } else {
            hex.textContent = hexDump;
        }

        const entriesSalt = this.selectedEntry?.entries_salt_used ?? "";
        const entriesSaltRow = (entriesSalt && entriesSalt !== prev.salt && entriesSalt !== "N/A" && entriesSalt !== "UNENCRYPTED")
            ? `<tr><th>${this.t("preview_entries_salt")}:</th><td class="mono">${entriesSalt}</td></tr>`
            : "";
        details.innerHTML = `<table class="details-table"><tbody>
                    <tr><th>${this.t("preview_file_name")}:</th><td>${prev.name}</td></tr>
                    <tr><th>${this.t("preview_file_type")}:</th><td>${prev.file_type}</td></tr>
                    <tr><th>${this.t("preview_source")}:</th><td>${prev.source}</td></tr>
                    <tr><th>${this.t("preview_salt")}:</th><td class="mono">${prev.salt}</td></tr>
                    ${entriesSaltRow}
                    <tr><th>${this.t("preview_extracted")}:</th><td>${this.t("unit_bytes", [prev.size.toLocaleString()])}</td></tr>
                    <tr><th>${this.t("preview_compressed")}:</th><td>${this.t("unit_bytes", [prev.raw_size.toLocaleString()])}</td></tr>
                    <tr><th>${this.t("preview_offset")}:</th><td class="mono">0x${prev.offset.toString(16).toUpperCase()}</td></tr>
                    <tr><th>${this.t("preview_checksum")}:</th><td class="mono">0x${prev.checksum.toString(16).toUpperCase()}</td></tr>
                    <tr><th>${this.t("preview_flags")}:</th><td class="mono">0x${prev.flags.toString(16).toUpperCase()}</td></tr>
                </tbody></table>`;
    }

    private async selectFile(e: AggregateEntry, div: HTMLElement) {
        this.selectedEntry = e;
        document.querySelectorAll(".tree-item").forEach(i => (i as HTMLElement).style.background = "transparent");
        div.style.background = "color-mix(in srgb, var(--accent-cyan) 20%, transparent)";
        this.log(this.t("log_selected", [e.name]));

        const visual = document.getElementById("preview-visual")!;
        visual.textContent = this.t("preview_loading");
        visual.className = "preview-tab-content active";

        const req = ++this.selectGen;
        try {
            const prev = await this.fetchPreview(e);
            if (req !== this.selectGen) return; // a newer selection owns the panel
            await this.applyPreviewToPanel(prev, { entry: e });
        } catch (err) {
            if (req !== this.selectGen) return;
            this.log(this.t("preview_error", [String(err)]), "error");
            visual.className = "preview-tab-content active";
            visual.textContent = String(err);
        }
    }

    private async openLooseFile(path: string): Promise<void> {
        this.selectedEntry = null;
        this.loadedEntries = [];
        const treeEl = document.getElementById("file-tree");
        if (treeEl) treeEl.innerHTML = `<div class="tree-empty-state">${path.split(/[\\/]/).pop()}</div>`;

        document.querySelector('.nav-item[data-tab="list"]')?.dispatchEvent(new Event('click'));

        const visual = document.getElementById("preview-visual")!;
        visual.textContent = this.t("preview_loading");
        visual.className = "preview-tab-content active";

        const req = ++this.selectGen;
        try {
            const prev = await invoke("preview_loose_file", { path }) as PreviewData;
            if (req !== this.selectGen) return;
            await this.applyPreviewToPanel(prev, { loosePath: path });
            this.log(this.t("log_opened_loose", [prev.name, this.t("unit_bytes", [prev.size.toLocaleString()])]));
        } catch (err) {
            if (req !== this.selectGen) return;
            visual.textContent = this.t("preview_error", [String(err)]);
            visual.className = "preview-tab-content active";
            this.log(this.t("log_loose_preview_error", [String(err)]), "error");
        }
    }

    private async extractSelected() {
        if (!this.selectedEntry) {
            await message(this.t("msg_select_file_first"), { title: this.t("dlg_no_selection"), kind: "error" });
            return;
        }
        const fileName = this.selectedEntry.name.split(/[\\/¥₩]/).pop() || "extracted_file";
        const dest = await save({ defaultPath: fileName });
        if (dest) {
            const skey = (this.selectedEntry.salt_used === "N/A" || this.selectedEntry.salt_used === "Search/Default") ? null : this.selectedEntry.salt_used;
            try {
                await invoke("extract_file_to", { 
                    archive: this.selectedEntry.source_archive, 
                    entry: this.selectedEntry.name, 
                    dest: dest, 
                    key: skey 
                });
                this.log(this.t("extract_success", [dest]), "success");
            } catch(e) { this.log(this.t("msg_error_fmt", [String(e)]), "error"); }
        }
    }

    private async extractAll() {
        if (this.loadedEntries.length === 0) return;
        const out = await open({ directory: true });
        if (!out || Array.isArray(out)) return;
        this._taskStartTime = Date.now();
        this.updateProgress(0, this.t("msg_extracting"));
        try {
            const isSeq = !this.currentArchive.toLowerCase().endsWith(".it") && !this.currentArchive.toLowerCase().endsWith(".pack");
            if (isSeq) {
                const seen = new Set<string>();
                for (const e of this.loadedEntries) {
                    if (!e.source_archive || seen.has(e.source_archive)) continue;
                    seen.add(e.source_archive);
                    const key = (e.salt_used === "N/A" || e.salt_used === "Search/Default") ? null : e.salt_used;
                    await invoke("extract_pack_to", { input: e.source_archive, output: out, key, filters: [] });
                }
            } else {
                const salt = this.loadedEntries[0]?.salt_used;
                const key = (salt === "N/A" || salt === "Search/Default") ? null : salt;
                await invoke("extract_pack_to", { input: this.currentArchive, output: out, key, filters: [] });
            }
            this.log(this.t("extract_success", [this.currentArchive]), "success");
        } catch (e) {
            this._taskStartTime = null;
            this.updateProgress(0, "");
            this.log(this.t("msg_error_fmt", [String(e)]), "error");
        }
    }

    private async convertTo(ext: string) {
        if (this._taskStartTime !== null) {
            await message(this.t("msg_task_running"), { title: this.t("dlg_task_in_progress"), kind: "warning" });
            return;
        }
        if (!this.currentArchive) return;
        const out = await save({
            defaultPath: this.currentArchive.replace(/\.(it|pack)$/i, "") + "." + ext,
            filters: [{ name: ext.toUpperCase(), extensions: [ext] }]
        });
        if (out) {
            this._taskStartTime = Date.now();
            try {
                const salt = (this.loadedEntries[0]?.salt_used === "N/A" || this.loadedEntries[0]?.salt_used === "Search/Default") ? null : this.loadedEntries[0]?.salt_used;
                let wrapData = false;
                const hasDataFolder = this.loadedEntries.some(e => {
                    const first = e.name.split(/[\\/]/)[0].toLowerCase();
                    return first === "data";
                });
                if (!hasDataFolder) {
                    wrapData = await ask(this.t("dataWrapPrompt"), { title: this.t("dataWrapTitle"), kind: 'warning' });
                }
                await invoke("run_convert", { input: this.currentArchive, output: out, key: salt, wrapData });
                this.log(this.t("log_converted_to", [ext.toUpperCase(), out]), "success");
            } catch (e) { this.log(this.t("msg_error_fmt", [String(e)]), "error"); }
            finally { this._taskStartTime = null; }
        }
    }

    private async handleTerminalCommand(cmd: string) {
        if (!cmd.trim()) return;
        const args = cmd.split(' ');
        const base = args[0].toLowerCase();

        if (base === "clear") {
            const logView = document.getElementById("log-view");
            if (logView) logView.innerHTML = "";
            return;
        }
        if (base === "help") {
            this.log(this.t("term_help"));
            return;
        }
        if (base === "logs") {
            await invoke("open_log_file");
            return;
        }
        if (base === "salts") {
            if (this.engineSalts.length === 0) {
                try { this.engineSalts = await invoke("get_all_salts") as string[]; } catch (_) {}
            }
            const suggested = ["@6QeTuOaDgJlZcBm#9", "})wWb4?-sVGHNoPKpc"];
            const userHistory = (this.config.salt_history || []).map(s => s.trim());
            const all = [...new Set([...suggested, ...userHistory, ...this.engineSalts])].filter(s => s.length > 0);
            this.log(`${this.t("term_salts_loaded", [String(all.length)])}\n${all.join('\n')}`);
            return;
        }
        if (base === "version") {
            this.log(this.t("title"), "info");
            return;
        }

        try {
            const r = await invoke("execute_terminal_command", { command: cmd }) as string;
            this.log(r, "info");
        } catch (e) { this.log(`${e}`, "error"); }
    }

    private initTooltip() {
        const tip = document.createElement('div');
        tip.id = 'app-tooltip';
        document.body.appendChild(tip);
        let showTimer: number | null = null;

        // Any value that is a locale key resolves to its translation; raw text passes through.
        const textOf = (anchor: HTMLElement) => {
            const key = anchor.dataset.tooltip || '';
            const translated = this.t(key);
            return translated && translated !== key ? translated : key;
        };
        // The Browser tab's page is a native window drawn above this document, so a
        // tooltip beside the sidebar is hidden under it. A title tooltip is drawn by
        // Windows above every window.
        const overNativePage = (anchor: HTMLElement) =>
            this.browserOpened && !this.scriptsOpen && this.isBrowserTabActive() && !!anchor.closest('.sidebar');

        const show = (anchor: HTMLElement) => {
            const text = textOf(anchor);
            if (!text) return;
            tip.textContent = text;
            // Measure at the top left: a fixed box near the right edge shrinks to the
            // space left, which gives the wrong size for the new position.
            tip.style.left = '0px';
            tip.style.top = '0px';
            tip.style.opacity = '1';

            const r = anchor.getBoundingClientRect();
            const tw = tip.offsetWidth;
            const th = tip.offsetHeight;
            let x = r.right + 8;
            let y = r.top + (r.height - th) / 2;
            if (x + tw > window.innerWidth - 4) x = r.left - tw - 8;
            y = Math.max(4, Math.min(y, window.innerHeight - th - 4));
            tip.style.left = x + 'px';
            tip.style.top = y + 'px';
        };

        document.addEventListener('mouseover', (e) => {
            const anchor = (e.target as Element).closest('[data-tooltip]') as HTMLElement | null;
            if (showTimer) clearTimeout(showTimer);
            if (!anchor?.dataset.tooltip) { tip.style.opacity = '0'; return; }
            if (overNativePage(anchor)) {
                tip.style.opacity = '0';
                anchor.title = textOf(anchor);
                anchor.dataset.tipTitle = '1';
                return;
            }
            // Drop a title set over the Browser tab so it does not show beside this tooltip.
            if (anchor.dataset.tipTitle) { anchor.removeAttribute('title'); delete anchor.dataset.tipTitle; }
            showTimer = window.setTimeout(() => show(anchor), 180);
        });

        document.addEventListener('mouseout', (e) => {
            const anchor = (e.target as Element).closest('[data-tooltip]');
            const related = e.relatedTarget as Element | null;
            if (!anchor?.contains(related)) {
                if (showTimer) clearTimeout(showTimer);
                tip.style.opacity = '0';
            }
        });

        document.addEventListener('click', () => { tip.style.opacity = '0'; });
        document.addEventListener('scroll', () => { tip.style.opacity = '0'; }, true);
    }

    private updateProgress(percent: number, msg: string, indeterminate = false) {
        const dashBar = document.getElementById("dash-pipe-extract") as HTMLElement | null;
        const dashLabel = document.getElementById("dash-pipe-label");
        if (dashBar) dashBar.style.width = indeterminate ? "100%" : `${percent}%`;
        if (dashLabel) dashLabel.textContent = msg || (percent === 0 ? this.t("dash_pipe_idle") : "");

        const bar = document.getElementById("progress-bar");
        if (bar) {
            if (indeterminate) {
                bar.classList.add("indeterminate");
                bar.style.width = "100%";
            } else {
                bar.classList.remove("indeterminate");
                bar.style.width = `${percent}%`;
            }
        }

        const eta = document.getElementById("eta-msg");
        if (eta) eta.textContent = msg;
    }

    private async wipeHistory() {
        this.config.salt_history = ["})wWb4?-sVGHNoPKpc"];
        await this.saveConfig();
        await message(this.t("historyWiped"), { title: this.t("success"), kind: "info" });
        this.log(this.t("historyWiped"), "success");
    }

    private handleAutoInput(path: string, fullSeq = false) {
        const lp = path.toLowerCase();
        const isLoose = lp.endsWith(".dds") || lp.endsWith(".pmg") || lp.endsWith(".compiled");
        if (isLoose) {
            this.openLooseFile(path).catch(() => {});
            return;
        }

        const isArchive = lp.endsWith(".it") || lp.endsWith(".pack");
        if (isArchive) {
            (document.getElementById("list-input") as HTMLInputElement).value = path;
            (document.getElementById("extract-input") as HTMLInputElement).value = path;
            this.handlePathAutoFill("extract-input", path);

            if (this.config.startup_auto_extract) {
                this.runList(fullSeq);
            }
            if (this.config.startup_auto_switch) {
                document.querySelector('.nav-item[data-tab="list"]')?.dispatchEvent(new Event('click'));
            }
        } else {
            (document.getElementById("pack-input") as HTMLInputElement).value = path;
            (document.getElementById("extract-output") as HTMLInputElement).value = path;
            this.handlePathAutoFill("pack-input", path);
        }
    }

    private formatDuration(ms: number): string {
        if (ms < 1000) return `${ms}ms`;
        const s = Math.round(ms / 1000);
        if (s < 60) return `${s}s`;
        const m = Math.floor(s / 60);
        const rem = s % 60;
        return rem > 0 ? `${m}m ${rem}s` : `${m}m`;
    }

    private setupAppUpdate() {
        document.getElementById("btn-app-update-check")?.addEventListener("click", () => this.checkAppUpdate(false));
        document.getElementById("btn-app-update-install")?.addEventListener("click", () => this.installAppUpdate());
    }

    /** Compares this exe with the latest GitHub release. At startup a failure is
     *  logged quietly and a newer version installs itself when app_auto_update is on.
     *  Returns true when an update was installed and the app is restarting. */
    private async checkAppUpdate(atStartup: boolean): Promise<boolean> {
        const status = document.getElementById("app-update-status");
        const install = document.getElementById("btn-app-update-install") as HTMLButtonElement | null;
        const tag = this.t("log_tag_update");
        if (status) status.textContent = this.t("app_update_checking");
        try {
            const info = await invoke<{ current: string; latest: string; newer: boolean; page_url: string }>("check_app_update");
            if (!info.newer) {
                const msg = this.t("app_update_current", [info.current]);
                if (status) status.textContent = msg;
                if (!atStartup) this.log(`${tag} ${msg}`, "info");
                return false;
            }
            const msg = this.t("app_update_available", [info.latest, info.current]);
            if (status) status.textContent = msg;
            if (install) {
                install.textContent = this.t("btn_app_update_install", [info.latest]);
                install.style.display = "";
            }
            this.log(`${tag} ${msg}`, "warn");
            return atStartup && this.config.app_auto_update && await this.installAppUpdate();
        } catch (e) {
            const msg = this.t("app_update_check_failed", [String(e)]);
            if (status) status.textContent = msg;
            this.log(`${tag} ${msg}`, atStartup ? "info" : "error");
            return false;
        }
    }

    /** Self-update while the window is still hidden. The check gets 3 s; on a slow
     *  network it returns null and the startup chain checks again after the window
     *  shows. Returns true when the new exe is installed and the app is restarting. */
    private async startupSelfUpdate(): Promise<boolean | null> {
        const timeout = new Promise<null>(r => window.setTimeout(() => r(null), 3000));
        const info = await Promise.race([
            invoke<{ newer: boolean }>("check_app_update").catch(() => null),
            timeout,
        ]);
        if (!info) return null;
        if (!info.newer) return false;
        return await this.installAppUpdate();
    }

    /** Checks for a newer release, then downloads it over this exe and restarts into
     *  it. When this exe is already the latest, it logs that and downloads nothing.
     *  Returns true when the new exe was installed. */
    private async installAppUpdate(): Promise<boolean> {
        const status = document.getElementById("app-update-status");
        const install = document.getElementById("btn-app-update-install") as HTMLButtonElement | null;
        const tag = this.t("log_tag_update");
        const skip = (current: string) => {
            const msg = this.t("app_update_skip", [current]);
            if (status) status.textContent = msg;
            if (install) install.style.display = "none";
            this.log(`${tag} ${msg}`, "info");
        };
        if (install) install.disabled = true;
        try {
            if (status) status.textContent = this.t("app_update_checking");
            const info = await invoke<{ current: string; latest: string; newer: boolean }>("check_app_update");
            if (!info.newer) { skip(info.current); return false; }

            if (status) status.textContent = this.t("app_update_downloading");
            this.log(`${tag} ${this.t("app_update_downloading")}`, "info");
            const version = await invoke<string | null>("install_app_update");
            if (!version) { skip(info.current); return false; }
            const msg = this.t("app_update_installed", [version]);
            if (status) status.textContent = msg;
            this.log(`${tag} ${msg}`, "success");
            return true;
        } catch (e) {
            const msg = this.t("app_update_failed", [String(e)]);
            if (status) status.textContent = msg;
            this.log(`${tag} ${msg}`, "error");
            return false;
        } finally {
            if (install) install.disabled = false;
        }
    }

    private setupDatabaseTab() {
        const searchInput = document.getElementById("db-search-input") as HTMLInputElement;
        const typeSelect = document.getElementById("db-search-type") as HTMLSelectElement;
        const resultsDiv = document.getElementById("db-search-results");
        if (!searchInput || !typeSelect || !resultsDiv) return;

        let dbCache: any = null;

        const performSearch = async () => {
            const query = searchInput.value.toLowerCase().trim();
            const type = typeSelect.value;
            if (!query) {
                resultsDiv.replaceChildren();
                return;
            }

            if (!dbCache) {
                resultsDiv.textContent = this.t("db_loading");
                try {
                    const itemsRes = await fetch("/mabipatcher/mabi-files/db/items.json");
                    const items = itemsRes.ok ? await itemsRes.json() : [];
                    const raceRes = await fetch("/mabipatcher/mabi-files/db/race.json");
                    const races = raceRes.ok ? await raceRes.json() : [];
                    dbCache = { items, races };
                } catch (e) {
                    resultsDiv.textContent = this.t("db_load_error", [String(e)]);
                    return;
                }
            }

            resultsDiv.textContent = this.t("db_searching");
            let hits: any[] = [];
            
            for (const item of dbCache.items) {
                if (hits.length > 50) break;
                let match = false;
                if (type === "id" && String(item.ID) === query) match = true;
                else if (type === "name" && item.Text_Name1 && item.Text_Name1.toLowerCase().includes(query)) match = true;
                else if (type === "feature" && item.Feature && item.Feature.toLowerCase().includes(query)) match = true;
                else if (type === "internal" && item.XMLName && item.XMLName.toLowerCase().includes(query)) match = true;
                else if (type === "description" && item.Text_Desc1 && item.Text_Desc1.toLowerCase().includes(query)) match = true;
                
                if (match) hits.push({ ...item, _source: "Item" });
            }

            for (const race of dbCache.races) {
                if (hits.length > 50) break;
                let match = false;
                if (type === "id" && String(race.ID) === query) match = true;
                else if (type === "name" && race.name && race.name.toLowerCase().includes(query)) match = true;
                
                if (match) hits.push({ ...race, _source: "Race" });
            }

            if (hits.length === 0) {
                resultsDiv.textContent = this.t("db_no_results");
                return;
            }

            // Built with DOM nodes: item names and descriptions come from game data.
            const ul = document.createElement("ul");
            ul.className = "db-results";
            for (const h of hits) {
                const li = document.createElement("li");
                const head = document.createElement("strong");
                head.textContent = `[${this.t(h._source === "Item" ? "db_source_item" : "db_source_race")}] ID: ${h.ID}`;
                const desc = document.createElement("div");
                desc.className = "db-result-desc";
                desc.textContent = h.Text_Desc1 || "";
                li.append(head, ` - ${h.Text_Name1 || h.name || h.XMLName || this.t("db_unknown")}`, desc);
                ul.appendChild(li);
            }
            resultsDiv.replaceChildren(ul);
        };

        searchInput.addEventListener("input", () => {
            clearTimeout((searchInput as any)._timeout);
            (searchInput as any)._timeout = setTimeout(performSearch, 300);
        });
        typeSelect.addEventListener("change", performSearch);
    }

    private applyUrlParams() {
        const params = new URLSearchParams(window.location.search);
        const path = window.location.pathname;
        if (path.includes("/database")) {
            document.getElementById("tab-database")?.click();
        }
        
        const itemId = params.get("itemid");
        const race = params.get("race");
        const classId = params.get("classid");
        const vfsPath = params.get("path");
        
        if (itemId || race || classId) {
            document.getElementById("tab-database")?.click();
            const searchInput = document.getElementById("db-search-input") as HTMLInputElement;
            const typeSelect = document.getElementById("db-search-type") as HTMLSelectElement;
            if (searchInput && typeSelect) {
                if (itemId) { searchInput.value = itemId; typeSelect.value = "id"; }
                else if (race) { searchInput.value = race; typeSelect.value = "name"; }
                else if (classId) { searchInput.value = classId; typeSelect.value = "feature"; }
                searchInput.dispatchEvent(new Event("input"));
            }
        }
        
        if (vfsPath) {
            document.getElementById("tab-list")?.click();
            const fileFilter = document.getElementById("file-search-filter") as HTMLInputElement;
            if (fileFilter) {
                fileFilter.value = vfsPath;
                fileFilter.dispatchEvent(new Event("input"));
            }
        }
    }

    private setupEventListen() {
        listen("progress", (event) => {
            const p = event.payload as { current: number; total: number; msg: string; bytes?: number; total_bytes?: number };

            if (p.msg === "Complete") {
                this._taskStartTime = null;
                this.updateProgress(100, this.t("msg_complete"));
                setTimeout(() => this.updateProgress(0, ""), 2000);
                return;
            }

            if (p.current === 0 && p.total === 0) {
                this.updateProgress(0, p.msg || "");
                return;
            }

            const percent = p.total > 0 ? (p.current / p.total) * 100 : 0;
            const pctStr = p.total > 0 ? `${Math.round(percent)}%` : "";

            let parts: string[] = [];
            if (pctStr) parts.push(pctStr);

            if (p.total_bytes && p.bytes && p.bytes > 0) {
                const mb = (p.bytes / 1048576).toFixed(1);
                const totalMb = (p.total_bytes / 1048576).toFixed(1);
                parts.push(`${mb}/${totalMb} MB`);
            }

            if (this._taskStartTime !== null && p.current > 1 && p.total > 0) {
                const elapsed = Date.now() - this._taskStartTime;
                const rate = p.current / elapsed;
                const remaining = p.total - p.current;
                const etaMs = rate > 0 ? remaining / rate : 0;
                if (etaMs > 500) parts.push(this.t("progress_eta", [this.formatDuration(etaMs)]));
            }

            this.updateProgress(percent, parts.join(" — "));
        });

        listen("log-message", (event) => {
            const p = event.payload as { message: string, level: string };
            this.log(p.message, p.level, true); // fromRust=true: already in log.txt via WriteLogger
        });

        listen("open-file", (event) => {
            const data = event.payload as { path: string, full_sequence: boolean } | string;
            const path = typeof data === "string" ? data : data.path;
            const fullSeq = typeof data === "string" ? false : data.full_sequence;
            this.handleAutoInput(path, fullSeq);
        });

        listen("tauri://drag-drop", async (event) => {
            const p = event.payload as any;
            // Dropped onto the List tab tree of an open archive: add/merge into it
            if (p.paths && p.paths.length > 0 && await this.vfsHandleExternalDrop(p.paths, p.position)) return;
            if (p.paths && p.paths.length > 0) {
                const path = p.paths[0];
                this.log(`[DROP] ${path}`);
                const lp = path.toLowerCase();
                if (lp.endsWith(".it") || lp.endsWith(".pack")) {
                    // Archive drag: always open list tab and load — don't check startup_auto_switch
                    (document.getElementById("list-input") as HTMLInputElement).value = path;
                    (document.getElementById("extract-input") as HTMLInputElement).value = path;
                    this.handlePathAutoFill("extract-input", path);
                    document.querySelector('.nav-item[data-tab="list"]')?.dispatchEvent(new Event('click'));
                    this.runList();
                } else {
                    this.handleAutoInput(path);
                }
            }
        });
    }
}

// Disable WebView2 native right-click context menu everywhere except text inputs.
// Without this, right-clicking shows an "Import passwords / Send tab to your devices"
// browser menu which blocks window minimize/maximize and is never useful here.
document.addEventListener("contextmenu", (e) => {
    const t = e.target as HTMLElement;
    const editable = t.tagName === "INPUT" || t.tagName === "TEXTAREA" || (t as HTMLElement).isContentEditable;
    if (!editable) e.preventDefault();
});

new App();
