//! Persisted main-window geometry for the Tauri GUI.
//!
//! Kept free of Tauri types so parsing, clamping and file handling can be unit
//! tested without starting an event loop. `lib.rs` converts the live window and
//! monitor values into the plain types defined here.
//!
//! All coordinates and sizes are physical pixels, the same space as Tauri's
//! `outer_position`/`outer_size` and the monitor work areas, so multi-monitor
//! layouts with negative origins and Windows DPI scaling stay consistent.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Version of the saved geometry schema (stored under `window_state` in
/// config.json). A value written by a different version is ignored
/// (first-run defaults apply) instead of being misread; the next save
/// rewrites it in the current format.
pub const SCHEMA_VERSION: u32 = 1;

/// Smallest sensible window in logical pixels. At restore time this is scaled
/// by the target monitor's DPI factor and converted to physical pixels.
pub const MIN_WIDTH: u32 = 640;
pub const MIN_HEIGHT: u32 = 480;

/// Upper bound for a single dimension or coordinate. Guards against absurd or
/// corrupted values; no real monitor layout comes close.
pub const MAX_DIMENSION: u32 = 16384;
pub const MAX_COORD: i32 = 1_000_000;

const DEFAULT_SCALE: f64 = 1.0;
const MIN_SCALE: f64 = 0.5;
const MAX_SCALE: f64 = 8.0;

fn default_version() -> u32 {
    SCHEMA_VERSION
}

/// Saved geometry of the main window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowState {
    #[serde(default = "default_version")]
    pub version: u32,
    /// Outer (including window frame) top-left position in physical pixels.
    /// `None` when the windowing system does not expose it (for example
    /// Wayland); the size is still restored then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<i32>,
    /// Client (inner) size in physical pixels. Tauri's `set_size` sets the
    /// inner size, so frame decorations are never counted twice across restarts.
    pub width: u32,
    pub height: u32,
    /// Outer (including window frame) size in physical pixels, used only to keep
    /// the whole frame inside a monitor's work area. Optional so a partial or
    /// older file still restores its inner size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_height: Option<u32>,
    #[serde(default)]
    pub maximized: bool,
}

/// One monitor's usable work area (physical pixels) plus its DPI scale factor.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MonitorArea {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub scale_factor: f64,
}

impl WindowState {
    /// Parse and validate a state file. Missing, truncated, corrupt or
    /// nonsensical input yields `None` so the caller keeps first-run defaults.
    pub fn parse(json: &str) -> Option<Self> {
        let raw: Self = serde_json::from_str(json).ok()?;
        raw.sanitize()
    }

    /// Validate and normalize the values; `None` when the state is unusable.
    /// Out-of-range coordinates or an inconsistent frame size are dropped
    /// individually so a damaged file can still restore the rest.
    fn sanitize(mut self) -> Option<Self> {
        if self.version == 0 || self.version > SCHEMA_VERSION {
            return None;
        }
        self.version = SCHEMA_VERSION;
        if self.width == 0
            || self.height == 0
            || self.width > MAX_DIMENSION
            || self.height > MAX_DIMENSION
        {
            return None;
        }
        // A position needs both coordinates and must be within sane bounds.
        let position = match (self.x, self.y) {
            (Some(x), Some(y))
                if (x as i64).abs() <= MAX_COORD as i64
                    && (y as i64).abs() <= MAX_COORD as i64 =>
            {
                Some((x, y))
            }
            _ => None,
        };
        self.x = position.map(|(x, _)| x);
        self.y = position.map(|(_, y)| y);
        // The frame size can only be trusted when it contains the client area.
        let outer_ok = match (self.outer_width, self.outer_height) {
            (Some(w), Some(h)) => {
                w >= self.width
                    && h >= self.height
                    && w <= MAX_DIMENSION
                    && h <= MAX_DIMENSION
            }
            _ => false,
        };
        if !outer_ok {
            self.outer_width = None;
            self.outer_height = None;
        }
        Some(self)
    }

    /// Pretty-printed JSON with a trailing newline, as written to disk.
    pub fn to_json(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string());
        text.push('\n');
        text
    }

    /// Outer size used for monitor clamping, falling back to the inner size when
    /// the frame size is unknown or inconsistent.
    pub fn outer_size(&self) -> (u32, u32) {
        match (self.outer_width, self.outer_height) {
            (Some(w), Some(h)) if w >= self.width && h >= self.height => (w, h),
            _ => (self.width, self.height),
        }
    }

    /// Clamp this geometry to the connected monitors' work areas.
    ///
    /// * The monitor with the largest overlap wins. When the saved rectangle is
    ///   entirely off-screen (for example a removed monitor), the nearest
    ///   monitor is chosen, so the window can never come back unreachable.
    /// * The whole window frame is kept inside that monitor's work area, while
    ///   preserving positions on monitors with negative coordinates.
    /// * The window is never smaller than the logical minimum scaled by the
    ///   target monitor's DPI factor, and never larger than the work area.
    /// * Without a saved position the window is centred on the first monitor
    ///   (the caller passes monitors primary-first).
    /// * With no monitor information the size stays within the min/max bounds
    ///   and the position is left untouched.
    /// * The `maximized` flag is always preserved.
    pub fn clamp_to_monitors(&self, monitors: &[MonitorArea]) -> Self {
        let (saved_outer_w, saved_outer_h) = self.outer_size();
        let valid: Vec<&MonitorArea> = monitors
            .iter()
            .filter(|m| m.width > 0 && m.height > 0)
            .collect();

        if valid.is_empty() {
            // No monitor data: still enforce a sane size, keep position as-is.
            let min_w = scaled_min(MIN_WIDTH, DEFAULT_SCALE);
            let min_h = scaled_min(MIN_HEIGHT, DEFAULT_SCALE);
            let outer_w = saved_outer_w.clamp(min_w.min(MAX_DIMENSION), MAX_DIMENSION);
            let outer_h = saved_outer_h.clamp(min_h.min(MAX_DIMENSION), MAX_DIMENSION);
            let (inner_w, inner_h, outer_w, outer_h) = self.resized_with_outer(outer_w, outer_h);
            return WindowState {
                version: SCHEMA_VERSION,
                x: self.x,
                y: self.y,
                width: inner_w,
                height: inner_h,
                outer_width: Some(outer_w),
                outer_height: Some(outer_h),
                maximized: self.maximized,
            };
        }

        let position = match (self.x, self.y) {
            (Some(x), Some(y)) => Some((x, y)),
            _ => None,
        };

        // Pick the target monitor: largest overlap, else nearest, else primary.
        let target = if let Some((x, y)) = position {
            let wx1 = x as i64;
            let wy1 = y as i64;
            let wx2 = wx1 + saved_outer_w as i64;
            let wy2 = wy1 + saved_outer_h as i64;
            let mut best_area = 0i64;
            let mut best = None;
            for (index, m) in valid.iter().enumerate() {
                let area = overlap_area(wx1, wy1, wx2, wy2, m);
                if area > best_area {
                    best_area = area;
                    best = Some(index);
                }
            }
            match best {
                Some(index) => index,
                None => nearest_monitor(&valid, wx1, wy1, saved_outer_w, saved_outer_h),
            }
        } else {
            0
        };
        let monitor = valid[target];

        // Enforce the DPI-scaled minimum and never exceed the work area.
        let min_outer_w = scaled_min(MIN_WIDTH, monitor.scale_factor);
        let min_outer_h = scaled_min(MIN_HEIGHT, monitor.scale_factor);
        let max_outer_w = monitor.width.min(MAX_DIMENSION).max(1);
        let max_outer_h = monitor.height.min(MAX_DIMENSION).max(1);
        let outer_w = saved_outer_w.clamp(min_outer_w.min(max_outer_w), max_outer_w);
        let outer_h = saved_outer_h.clamp(min_outer_h.min(max_outer_h), max_outer_h);
        let (inner_w, inner_h, outer_w, outer_h) = self.resized_with_outer(outer_w, outer_h);

        let (x, y) = match position {
            Some((saved_x, saved_y)) => {
                let min_x = monitor.x as i64;
                let max_x = (monitor.x as i64 + monitor.width as i64 - outer_w as i64).max(min_x);
                let min_y = monitor.y as i64;
                let max_y = (monitor.y as i64 + monitor.height as i64 - outer_h as i64).max(min_y);
                (
                    (saved_x as i64).clamp(min_x, max_x) as i32,
                    (saved_y as i64).clamp(min_y, max_y) as i32,
                )
            }
            None => {
                let center_x = monitor.x as i64 + (monitor.width as i64 - outer_w as i64) / 2;
                let center_y = monitor.y as i64 + (monitor.height as i64 - outer_h as i64) / 2;
                (center_x as i32, center_y as i32)
            }
        };

        WindowState {
            version: SCHEMA_VERSION,
            x: Some(x),
            y: Some(y),
            width: inner_w,
            height: inner_h,
            outer_width: Some(outer_w),
            outer_height: Some(outer_h),
            maximized: self.maximized,
        }
    }

    /// Apply a new outer size while keeping the frame/client size difference, so
    /// shrinking the frame shrinks the client area by the same amount.
    fn resized_with_outer(&self, outer_w: u32, outer_h: u32) -> (u32, u32, u32, u32) {
        let (saved_outer_w, saved_outer_h) = self.outer_size();
        let deco_w = saved_outer_w.saturating_sub(self.width);
        let deco_h = saved_outer_h.saturating_sub(self.height);
        // A client area always keeps at least one pixel.
        let deco_w = deco_w.min(outer_w.saturating_sub(1));
        let deco_h = deco_h.min(outer_h.saturating_sub(1));
        let inner_w = outer_w.saturating_sub(deco_w).max(1);
        let inner_h = outer_h.saturating_sub(deco_h).max(1);
        (inner_w, inner_h, outer_w, outer_h)
    }
}

/// Minimum physical extent for a logical minimum at the given DPI scale.
fn scaled_min(logical: u32, scale_factor: f64) -> u32 {
    let scale = if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor.clamp(MIN_SCALE, MAX_SCALE)
    } else {
        DEFAULT_SCALE
    };
    let value = (logical as f64 * scale).ceil();
    if value.is_finite() && value >= 1.0 {
        (value as u32).min(MAX_DIMENSION)
    } else {
        logical.min(MAX_DIMENSION)
    }
}

/// Overlapping area between the window rectangle and a monitor's work area.
fn overlap_area(x1: i64, y1: i64, x2: i64, y2: i64, monitor: &MonitorArea) -> i64 {
    let mx1 = monitor.x as i64;
    let my1 = monitor.y as i64;
    let mx2 = mx1 + monitor.width as i64;
    let my2 = my1 + monitor.height as i64;
    let overlap_x = (x2.min(mx2) - x1.max(mx1)).max(0);
    let overlap_y = (y2.min(my2) - y1.max(my1)).max(0);
    overlap_x.saturating_mul(overlap_y)
}

/// Index of the monitor nearest to the centre of an off-screen window.
fn nearest_monitor(
    monitors: &[&MonitorArea],
    x: i64,
    y: i64,
    width: u32,
    height: u32,
) -> usize {
    let center_x = x + width as i64 / 2;
    let center_y = y + height as i64 / 2;
    let mut best = 0usize;
    let mut best_distance = i128::MAX;
    for (index, monitor) in monitors.iter().enumerate() {
        let mx1 = monitor.x as i64;
        let my1 = monitor.y as i64;
        let mx2 = mx1 + monitor.width as i64;
        let my2 = my1 + monitor.height as i64;
        let near_x = center_x.clamp(mx1, mx2);
        let near_y = center_y.clamp(my1, my2);
        let dx = (center_x - near_x) as i128;
        let dy = (center_y - near_y) as i128;
        let distance = dx * dx + dy * dy;
        if distance < best_distance {
            best_distance = distance;
            best = index;
        }
    }
    best
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Read and validate the state file. `None` for a missing, unreadable, corrupt
/// or partial file.
pub fn load(path: &Path) -> Option<WindowState> {
    let text = fs::read_to_string(path).ok()?;
    WindowState::parse(&text)
}

/// Atomically write text (config.json or a legacy state file): a unique temporary
/// file in the same directory is written, flushed and renamed over the target, so a
/// crash mid-write can never leave a half-written (or truncated) file.
pub fn write_text_atomic(path: &Path, json: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "state path has no directory"))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".window_state.{}.{}.tmp",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));

    let write_result = (|| -> io::Result<()> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(json.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(first_error) => {
            // Windows normally replaces an existing file on rename, but a
            // locked/odd filesystem can refuse; retry once after removing it.
            if path.exists() {
                let _ = fs::remove_file(path);
                if fs::rename(&tmp, path).is_ok() {
                    return Ok(());
                }
            }
            let _ = fs::remove_file(&tmp);
            Err(first_error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor(x: i32, y: i32, width: u32, height: u32) -> MonitorArea {
        MonitorArea {
            x,
            y,
            width,
            height,
            scale_factor: 1.0,
        }
    }

    fn window(x: i32, y: i32, width: u32, height: u32) -> WindowState {
        WindowState {
            version: SCHEMA_VERSION,
            x: Some(x),
            y: Some(y),
            width,
            height,
            outer_width: None,
            outer_height: None,
            maximized: false,
        }
    }

    fn framed(x: i32, y: i32, inner_w: u32, inner_h: u32, deco_w: u32, deco_h: u32) -> WindowState {
        WindowState {
            version: SCHEMA_VERSION,
            x: Some(x),
            y: Some(y),
            width: inner_w,
            height: inner_h,
            outer_width: Some(inner_w + deco_w),
            outer_height: Some(inner_h + deco_h),
            maximized: false,
        }
    }

    #[test]
    fn roundtrip_serialization() {
        let saved = WindowState {
            version: SCHEMA_VERSION,
            x: Some(-1200),
            y: Some(80),
            width: 1100,
            height: 850,
            outer_width: Some(1132),
            outer_height: Some(882),
            maximized: true,
        };
        let json = saved.to_json();
        assert!(json.ends_with('\n'));
        assert!(json.contains("\"version\": 1"));
        assert!(json.contains("\"x\": -1200"));
        assert!(json.contains("\"maximized\": true"));
        assert_eq!(WindowState::parse(&json), Some(saved));
    }

    #[test]
    fn parse_minimal_and_partial_files() {
        // Size only: position/frame are optional.
        let only_size = WindowState::parse(r#"{"width": 900, "height": 700}"#).unwrap();
        assert_eq!(only_size.x, None);
        assert_eq!(only_size.y, None);
        assert_eq!(only_size.outer_width, None);
        assert_eq!(only_size.width, 900);
        assert_eq!(only_size.height, 700);
        assert!(!only_size.maximized);
        assert_eq!(only_size.version, SCHEMA_VERSION);

        // Half a position is ignored rather than placing the window at y=0.
        let half = WindowState::parse(r#"{"x": 10, "width": 900, "height": 700}"#).unwrap();
        assert_eq!((half.x, half.y), (None, None));

        // A frame smaller than the client area is dropped, the size still applies.
        let bad_outer = WindowState::parse(
            r#"{"x": 10, "y": 20, "width": 900, "height": 700, "outer_width": 100, "outer_height": 100}"#,
        )
        .unwrap();
        assert_eq!(bad_outer.outer_width, None);
        assert_eq!(bad_outer.outer_height, None);
        assert_eq!(bad_outer.width, 900);

        // Unknown fields from a newer minor writer are ignored.
        let extra = WindowState::parse(
            r#"{"version": 1, "width": 900, "height": 700, "future_field": {"a": 1}}"#,
        )
        .unwrap();
        assert_eq!(extra.width, 900);
    }

    #[test]
    fn invalid_data_is_rejected() {
        for bad in [
            "",
            "not json",
            "{",
            "null",
            "[]",
            r#"{"width": 900}"#,
            r#"{"height": 700}"#,
            r#"{"width": 0, "height": 700}"#,
            r#"{"width": 900, "height": 0}"#,
            r#"{"width": -1, "height": 700}"#,
            r#"{"width": "900", "height": 700}"#,
            r#"{"width": 99999, "height": 700}"#,
            r#"{"width": 900, "height": 700, "version": 0}"#,
            r#"{"width": 900, "height": 700, "version": 2}"#,
            r#"{"width": 900, "height": 700, "x": 1.5, "y": 2}"#,
        ] {
            assert!(WindowState::parse(bad).is_none(), "should reject: {bad}");
        }
    }

    #[test]
    fn out_of_range_position_is_dropped_but_size_kept() {
        let state = WindowState::parse(
            r#"{"x": 5000000, "y": -5000000, "width": 900, "height": 700}"#,
        )
        .unwrap();
        assert_eq!((state.x, state.y), (None, None));
        assert_eq!((state.width, state.height), (900, 700));
    }

    #[test]
    fn geometry_inside_monitor_is_unchanged() {
        let monitors = [monitor(0, 0, 1920, 1040)];
        let saved = framed(100, 80, 1100, 850, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!(clamped, saved);
    }

    #[test]
    fn partially_offscreen_is_pulled_into_work_area() {
        let monitors = [monitor(0, 0, 1920, 1040)];
        // Outer frame 1132x882. Saved bottom-right corner hangs off the screen.
        let saved = framed(1800, 900, 1100, 850, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!(clamped.x, Some(1920 - 1132));
        assert_eq!(clamped.y, Some(1040 - 882));
        assert_eq!((clamped.width, clamped.height), (1100, 850));
        assert_eq!((clamped.outer_width, clamped.outer_height), (Some(1132), Some(882)));
    }

    #[test]
    fn fully_offscreen_is_moved_onto_a_monitor() {
        let monitors = [monitor(0, 0, 1920, 1040)];
        let saved = framed(5000, 5000, 1100, 850, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!(clamped.x, Some(1920 - 1132));
        assert_eq!(clamped.y, Some(1040 - 882));
        assert_eq!(clamped.maximized, false);
    }

    #[test]
    fn removed_monitor_falls_back_to_remaining_one() {
        // Saved on a right-hand monitor (x=2000) that is no longer connected.
        let monitors = [monitor(0, 0, 1920, 1040)];
        let saved = framed(2000, 100, 1100, 850, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!(clamped.x, Some(1920 - 1132));
        assert_eq!(clamped.y, Some(100));
        assert_eq!((clamped.width, clamped.height), (1100, 850));
    }

    #[test]
    fn multi_monitor_negative_coordinates_are_preserved() {
        // Primary on the right, secondary on the left with negative origin.
        let monitors = [monitor(0, 0, 1920, 1040), monitor(-1920, 0, 1920, 1040)];

        // Window fully on the left monitor stays there, negative x included.
        let saved = framed(-1500, 100, 1100, 850, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!(clamped.x, Some(-1500));
        assert_eq!(clamped.y, Some(100));

        // Window hanging off the left edge is pushed inside the left monitor.
        let hanging = framed(-2000, 100, 1100, 850, 32, 32);
        let clamped = hanging.clamp_to_monitors(&monitors);
        assert_eq!(clamped.x, Some(-1920));
        assert_eq!(clamped.y, Some(100));

        // A left-monitor window that overlaps the primary slightly stays on the
        // left monitor (largest overlap) and is pulled fully inside it.
        let straddling = framed(-600, 100, 1100, 850, 32, 32);
        let clamped = straddling.clamp_to_monitors(&monitors);
        assert_eq!(clamped.x, Some(-1132)); // -1920 + 1920 - 1132
        assert_eq!(clamped.y, Some(100));
    }

    #[test]
    fn largest_overlap_selects_the_right_monitor() {
        let monitors = [monitor(0, 0, 1920, 1040), monitor(1920, 0, 2560, 1440)];
        // Mostly on the second monitor; clamping keeps it inside the second.
        let saved = framed(1900, 100, 1100, 850, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        // x=1900 is left of the second monitor's origin, so it is pulled to 1920.
        assert_eq!(clamped.x, Some(1920));
        assert_eq!(clamped.y, Some(100));

        // Fully inside the second monitor stays untouched.
        let inside = framed(2000, 200, 1100, 850, 32, 32);
        assert_eq!(inside.clamp_to_monitors(&monitors), inside);
    }

    #[test]
    fn offscreen_position_picks_the_nearest_monitor() {
        let monitors = [monitor(0, 0, 1920, 1040), monitor(1920, 0, 1920, 1040)];
        let saved = framed(5000, 100, 1100, 850, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!(clamped.x, Some(1920 + 1920 - 1132));
        assert_eq!(clamped.y, Some(100));
    }

    #[test]
    fn tiny_size_is_raised_to_scaled_minimum() {
        let monitors = [monitor(0, 0, 1920, 1040)];
        let saved = framed(10, 10, 50, 40, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!((clamped.outer_width, clamped.outer_height), (Some(640), Some(480)));
        // Frame decoration is preserved: client area = minimum minus frame.
        assert_eq!((clamped.width, clamped.height), (640 - 32, 480 - 32));
        assert_eq!((clamped.x, clamped.y), (Some(10), Some(10)));
    }

    #[test]
    fn huge_size_is_shrunk_to_the_work_area() {
        let monitors = [monitor(0, 0, 1920, 1040)];
        let saved = framed(100, 100, 3000, 2000, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!((clamped.outer_width, clamped.outer_height), (Some(1920), Some(1040)));
        assert_eq!((clamped.width, clamped.height), (1920 - 32, 1040 - 32));
        assert_eq!((clamped.x, clamped.y), (Some(0), Some(0)));
    }

    #[test]
    fn work_area_offset_keeps_window_clear_of_a_top_bar() {
        // Work area starts at y=40 because of a top panel; height 1000.
        let monitors = [monitor(0, 40, 1920, 1000)];
        let saved = framed(100, 0, 1100, 850, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!(clamped.x, Some(100));
        assert_eq!(clamped.y, Some(40));
        assert_eq!((clamped.width, clamped.height), (1100, 850));
    }

    #[test]
    fn missing_position_is_centred() {
        let monitors = [monitor(0, 0, 1920, 1040)];
        let mut saved = framed(0, 0, 1100, 850, 32, 32);
        saved.x = None;
        saved.y = None;
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!(clamped.x, Some((1920 - 1132) / 2));
        assert_eq!(clamped.y, Some((1040 - 882) / 2));
        assert_eq!((clamped.width, clamped.height), (1100, 850));
    }

    #[test]
    fn missing_position_centres_on_first_primary_monitor() {
        let monitors = [monitor(0, 0, 1920, 1040), monitor(-1920, 0, 1920, 1040)];
        let mut saved = window(0, 0, 800, 600);
        saved.x = None;
        saved.y = None;
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!(clamped.x, Some((1920 - 800) / 2));
        assert_eq!(clamped.y, Some((1040 - 600) / 2));
    }

    #[test]
    fn dpi_scale_raises_the_physical_minimum() {
        // 2560x1440 at 200%: minimum logical 640x480 -> 1280x960 physical.
        let monitors = [MonitorArea {
            x: 0,
            y: 0,
            width: 2560,
            height: 1440,
            scale_factor: 2.0,
        }];
        let saved = window(10, 10, 1100, 850);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!((clamped.width, clamped.height), (1280, 960));
        assert_eq!((clamped.x, clamped.y), (Some(10), Some(10)));
    }

    #[test]
    fn invalid_scale_factor_falls_back_to_one() {
        let monitors = [MonitorArea {
            x: 0,
            y: 0,
            width: 1920,
            height: 1040,
            scale_factor: f64::NAN,
        }];
        let clamped = window(0, 0, 10, 10).clamp_to_monitors(&monitors);
        assert_eq!((clamped.width, clamped.height), (640, 480));
    }

    #[test]
    fn no_monitor_information_keeps_position_and_bounds_size() {
        let saved = window(100, 80, 10, 10);
        let clamped = saved.clamp_to_monitors(&[]);
        assert_eq!((clamped.x, clamped.y), (Some(100), Some(80)));
        assert_eq!((clamped.width, clamped.height), (640, 480));

        let huge = window(100, 80, 50000, 50000);
        let clamped = huge.clamp_to_monitors(&[]);
        assert_eq!((clamped.width, clamped.height), (MAX_DIMENSION, MAX_DIMENSION));
        assert_eq!((clamped.x, clamped.y), (Some(100), Some(80)));

        // Invalid (zero-sized) monitor entries are ignored like no monitors.
        let zero = [monitor(0, 0, 0, 0)];
        let clamped = saved.clamp_to_monitors(&zero);
        assert_eq!((clamped.x, clamped.y), (Some(100), Some(80)));
    }

    #[test]
    fn maximized_flag_survives_clamping() {
        let monitors = [monitor(0, 0, 1920, 1040)];
        let mut saved = framed(5000, 5000, 1100, 850, 32, 32);
        saved.maximized = true;
        let clamped = saved.clamp_to_monitors(&monitors);
        assert!(clamped.maximized);
        assert_eq!(clamped.x, Some(1920 - 1132));
        // The normal rect (not a maximized frame) was clamped.
        assert_eq!((clamped.width, clamped.height), (1100, 850));
    }

    #[test]
    fn tiny_work_area_wins_over_minimum() {
        // Monitor smaller than the logical minimum: the window fits the monitor.
        let monitors = [monitor(0, 0, 500, 400)];
        let saved = framed(0, 0, 1100, 850, 32, 32);
        let clamped = saved.clamp_to_monitors(&monitors);
        assert_eq!((clamped.outer_width, clamped.outer_height), (Some(500), Some(400)));
        assert_eq!((clamped.width, clamped.height), (500 - 32, 400 - 32));
        assert_eq!((clamped.x, clamped.y), (Some(0), Some(0)));
    }

    fn temp_state_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mabi-window-state-test-{}-{}",
            std::process::id(),
            name
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("window_state.json")
    }

    #[test]
    fn load_missing_and_corrupt_files_are_none() {
        let path = temp_state_path("missing");
        assert_eq!(load(&path), None);

        fs::write(&path, b"{ this is not json").unwrap();
        assert_eq!(load(&path), None);

        fs::write(&path, b"{\"width\": 900, \"height\": 700").unwrap(); // truncated
        assert_eq!(load(&path), None);
    }

    #[test]
    fn write_text_atomic_roundtrip_and_replace() {
        let path = temp_state_path("roundtrip");
        let saved = WindowState {
            version: SCHEMA_VERSION,
            x: Some(123),
            y: Some(45),
            width: 1100,
            height: 850,
            outer_width: Some(1132),
            outer_height: Some(882),
            maximized: false,
        };
        write_text_atomic(&path, &saved.to_json()).unwrap();
        assert_eq!(load(&path), Some(saved));
        // Only the final file plus the parent directory remains (temp renamed away).
        let entries: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["window_state.json".to_string()]);

        // Replace an existing file; a corrupt old file is overwritten too.
        fs::write(&path, b"garbage").unwrap();
        let updated = WindowState { width: 900, height: 700, ..saved };
        write_text_atomic(&path, &updated.to_json()).unwrap();
        assert_eq!(load(&path), Some(updated));

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
