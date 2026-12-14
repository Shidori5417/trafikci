use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use anyhow::Result;
use ratatui::{
    DefaultTerminal, Frame,
    crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::Line,
    widgets::{Block, Clear, Paragraph, Row, Sparkline, Table, TableState, Wrap},
};
use trafikci_common::ProcessKey;

use crate::{
    Monitor, Snapshot,
    model::{HISTORY_LEN, Process, Sort, Tracker, visible},
    schedule_next,
};

#[derive(Default)]
struct View {
    selection: Option<ProcessKey>,
    table: TableState,
    filter: String,
    editing: bool,
    help: bool,
    sort: Sort,
    indices: Vec<usize>,
}

impl View {
    fn refresh(&mut self, rows: &[Process]) {
        self.indices = visible(rows, &self.filter, self.sort);
        let selected = self
            .selection
            .and_then(|key| {
                self.indices
                    .iter()
                    .position(|&index| rows[index].key == key)
            })
            .or_else(|| self.table.selected())
            .unwrap_or(0)
            .min(self.indices.len().saturating_sub(1));
        self.select(rows, selected);
    }

    fn select(&mut self, rows: &[Process], index: usize) {
        self.selection = self.indices.get(index).map(|&i| rows[i].key);
        self.table.select(self.selection.map(|_| index));
    }

    fn key(&mut self, key: KeyEvent, rows: &[Process]) -> bool {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return false;
        }
        if self.help {
            match key.code {
                KeyCode::Char('q') => return false,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::F(1) => self.help = false,
                _ => {}
            }
            return true;
        }
        if self.editing {
            match key.code {
                KeyCode::Esc => {
                    self.filter.clear();
                    self.editing = false;
                }
                KeyCode::Enter => self.editing = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) if !c.is_control() => self.filter.push(c),
                _ => {}
            }
            self.refresh(rows);
            return true;
        }

        let current = self.table.selected().unwrap_or(0);
        let last = self.indices.len().saturating_sub(1);
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return false,
            KeyCode::Char('?') | KeyCode::F(1) => self.help = true,
            KeyCode::Char('/') => self.editing = true,
            KeyCode::Char('s') => {
                self.sort = self.sort.next();
                self.refresh(rows);
            }
            KeyCode::Up | KeyCode::Char('k') => self.select(rows, current.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => self.select(rows, (current + 1).min(last)),
            KeyCode::Home => self.select(rows, 0),
            KeyCode::End => self.select(rows, last),
            _ => {}
        }
        true
    }
}

pub fn run(monitor: &mut Monitor, interval: Duration, stopped: &AtomicBool) -> Result<()> {
    let mut terminal = match ratatui::try_init() {
        Ok(terminal) => terminal,
        Err(error) => {
            let _ = ratatui::try_restore();
            return Err(error.into());
        }
    };
    let result = event_loop(&mut terminal, monitor, interval, stopped);
    let restored = ratatui::try_restore();
    result?;
    restored?;
    Ok(())
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    monitor: &mut Monitor,
    interval: Duration,
    stopped: &AtomicBool,
) -> Result<()> {
    let mut view = View::default();
    let mut snapshot = Snapshot {
        source: monitor.source.name(),
        elapsed_ms: 0,
        interval_ms: 0,
        processes: Vec::new(),
    };
    let mut next = Instant::now() + interval;
    let mut dirty = true;

    while !stopped.load(Ordering::Relaxed) {
        if Instant::now() >= next {
            snapshot = monitor.sample()?;
            view.refresh(&snapshot.processes);
            next = schedule_next(next, interval);
            dirty = true;
        }
        if dirty {
            terminal.draw(|frame| draw(frame, &mut view, &snapshot, &monitor.tracker))?;
            dirty = false;
        }

        let delay = next
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(100));
        if event::poll(delay)? {
            match event::read()? {
                Event::Key(key)
                    if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                {
                    if !view.key(key, &snapshot.processes) {
                        break;
                    }
                    dirty = true;
                }
                Event::Resize(_, _) => dirty = true,
                _ => {}
            }
        }
    }
    Ok(())
}

fn draw(frame: &mut Frame<'_>, view: &mut View, snapshot: &Snapshot, tracker: &Tracker) {
    let area = frame.area();
    let charts = if area.height >= 16 { 8 } else { 0 };
    let [title, list, detail, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(2),
        Constraint::Length(charts),
        Constraint::Length(1),
    ])
    .areas(area);
    let source = if snapshot.source == "demo" {
        "Demo"
    } else {
        "Canlı"
    };
    frame.render_widget(
        Paragraph::new(format!("trafikci · {source} · {}", view.sort.label()))
            .style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        title,
    );

    let wide = area.width >= 80;
    let widths = [
        Constraint::Length(8),
        Constraint::Min(10),
        Constraint::Length(13),
        Constraint::Length(13),
        Constraint::Length(13),
        Constraint::Length(13),
    ];
    let columns = if wide { 6 } else { 5 };
    let header = Row::new(
        ["PID", "Süreç", "İndirme", "Yükleme", "Toplam", "Cgroup"][..columns]
            .iter()
            .copied(),
    )
    .style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD));

    let rows = view.indices.iter().map(|&index| {
        let row = &snapshot.processes[index];
        let cells = [
            row.key.pid.to_string(),
            row.comm.clone(),
            format!("{}/s", format_bytes(row.rx_bytes_per_sec.into())),
            format!("{}/s", format_bytes(row.tx_bytes_per_sec.into())),
            format_bytes(u128::from(row.rx_bytes) + u128::from(row.tx_bytes)),
            row.key.cgroup_id.to_string(),
        ];
        Row::new(cells.into_iter().take(columns))
    });
    let table = Table::new(rows, &widths[..columns])
        .header(header)
        .column_spacing(1)
        .row_highlight_style(Style::new().fg(Color::Black).bg(Color::Cyan))
        .highlight_symbol("▸ ")
        .block(Block::bordered().title(format!(
            " Süreçler · {}/{} ",
            view.indices.len(),
            snapshot.processes.len()
        )));
    frame.render_stateful_widget(table, list, &mut view.table);
    if view.indices.is_empty() && list.width > 4 && list.height > 3 {
        let message = if snapshot.processes.is_empty() {
            "Trafik bekleniyor"
        } else {
            "Filtreyle eşleşen süreç yok"
        };
        frame.render_widget(
            Paragraph::new(message),
            Rect::new(list.x + 2, list.y + 2, list.width - 4, 1),
        );
    }

    if charts > 0 {
        render_detail(frame, detail, view, snapshot, tracker);
    }
    let status = if view.editing {
        format!("/{}▏  Enter uygula · Esc temizle", view.filter)
    } else if !view.filter.is_empty() {
        format!("/{}  ·  s sırala  ·  ? yardım  ·  q çık", view.filter)
    } else {
        "↑↓ seç · / filtrele · s sırala · ? yardım · q çık".into()
    };
    frame.render_widget(
        Paragraph::new(status).style(Style::new().fg(Color::Gray)),
        footer,
    );
    if view.help {
        render_help(frame, area);
    }
}

/// Seçili süreç başlığındaki planlanan egress etiketi. Paketlere hız sınırı henüz
/// uygulanmadığı için etiket bunu açıkça belirtir; kullanıcı trafiğin kısıtlandığını
/// varsaymamalıdır.
fn planned_egress_label(rate: Option<u64>) -> String {
    rate.map_or_else(String::new, |rate| {
        format!(
            " · planlanan egress {}/s (uygulanmıyor)",
            format_bytes(rate.into())
        )
    })
}

fn render_detail(
    frame: &mut Frame<'_>,
    detail: Rect,
    view: &View,
    snapshot: &Snapshot,
    tracker: &Tracker,
) {
    let selected = view
        .table
        .selected()
        .and_then(|i| view.indices.get(i))
        .and_then(|&i| snapshot.processes.get(i));
    let Some(row) = selected else {
        return;
    };
    let limit = planned_egress_label(row.planned_egress_bytes_per_sec);
    let title = format!(
        " {} · PID {} · cgroup {}{} ",
        row.comm, row.key.pid, row.key.cgroup_id, limit
    );
    let panel = Block::bordered().title(title);
    let [rx, tx] =
        Layout::vertical([Constraint::Length(3), Constraint::Length(3)]).areas(panel.inner(detail));
    frame.render_widget(panel, detail);
    let Some(history) = tracker.history(row.key) else {
        return;
    };
    let window = history.iter().skip(
        history
            .len()
            .saturating_sub(rx.width.saturating_sub(2) as usize),
    );
    let down: Vec<_> = window.clone().map(|sample| sample.rx).collect();
    let up: Vec<_> = window.map(|sample| sample.tx).collect();
    for (area, title, color, data) in [
        (rx, "İndirme", Color::Cyan, down),
        (tx, "Yükleme", Color::Yellow, up),
    ] {
        let max = data.iter().copied().max().unwrap_or(0).max(1);
        let text = format!(" {title} · {}/s tepe ", format_bytes(max.into()));
        let graph = Sparkline::default()
            .data(data)
            .max(max)
            .style(Style::new().fg(color))
            .block(Block::bordered().title(text));
        frame.render_widget(graph, area);
    }
}

fn render_help(frame: &mut Frame<'_>, area: Rect) {
    let width = area.width.min(56);
    let height = area.height.min(11);
    let popup = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, popup);
    let text = vec![
        Line::from("↑/↓ veya j/k  Süreç seç"),
        Line::from("Home/End     İlk/son süreç"),
        Line::from("/            PID, süreç adı veya cgroup ile filtrele"),
        Line::from("s            İndirme, yükleme ve toplama göre sırala"),
        Line::from("?/F1/Esc     Yardımı kapat"),
        Line::from("q/Ctrl+C     Çık"),
        Line::from(format!("Grafikler son {HISTORY_LEN} örneği tutar.")),
    ];
    frame.render_widget(
        Paragraph::new(text)
            .block(Block::bordered().title(" Yardım "))
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn format_bytes(bytes: u128) -> String {
    for (unit, divisor) in [
        ("TiB", 1u128 << 40),
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
    ] {
        if bytes >= divisor {
            let (whole, remainder) = (bytes / divisor, bytes % divisor);
            return format!("{whole}.{} {unit}", remainder * 10 / divisor);
        }
    }
    format!("{bytes} B")
}

#[cfg(test)]
mod tests {
    use ratatui::{Terminal, backend::TestBackend};

    use super::*;

    #[test]
    fn planned_egress_label_says_it_is_not_enforced() {
        assert_eq!(planned_egress_label(None), "");
        let label = planned_egress_label(Some(250_000));
        assert!(label.contains("planlanan egress"), "{label}");
        assert!(label.contains("uygulanmıyor"), "{label}");
    }

    #[test]
    fn filtering_and_help_render_on_the_normal_draw_path() {
        let source = crate::Source::Demo;
        let mut monitor = Monitor::new(source, crate::Config::default()).unwrap();
        let snapshot = monitor.sample().unwrap();
        let mut view = View::default();
        view.refresh(&snapshot.processes);
        for key in [KeyCode::Char('/'), KeyCode::Char('d'), KeyCode::Enter] {
            assert!(view.key(KeyEvent::new(key, KeyModifiers::NONE), &snapshot.processes));
        }
        assert_eq!(view.indices.len(), 1);
        assert_eq!(view.selection.unwrap().pid, 5811);

        let mut terminal = Terminal::new(TestBackend::new(100, 25)).unwrap();
        let render = |terminal: &mut Terminal<TestBackend>, view: &mut View| {
            terminal
                .draw(|frame| draw(frame, view, &snapshot, &monitor.tracker))
                .unwrap();
        };
        render(&mut terminal, &mut view);
        let buffer = terminal.backend().buffer().clone();
        assert!(format!("{buffer:?}").contains("Discord"));
        assert!(format!("{buffer:?}").contains("tepe"));

        view.key(
            KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE),
            &snapshot.processes,
        );
        render(&mut terminal, &mut view);
        assert!(format!("{:?}", terminal.backend().buffer()).contains("Yardım"));
    }
}
