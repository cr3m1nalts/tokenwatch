#ifndef TW_UI_INTERNAL_H
#define TW_UI_INTERNAL_H

/* Shared between the window shell (ui.c) and its pages (ui_*.c). Main thread only. */

#include <windows.h>

#include "alert.h"
#include "ui.h"

enum { TAB_STATUS, TAB_ALERTS, TAB_HISTORY, TAB_RULES, TAB_ABOUT, TAB_COUNT };

extern HWND g_main;
extern HWND g_child[TAB_COUNT];
extern int g_page;
extern ui_status g_status; /* what ui_set_status received */
extern BOOL g_status_set;
extern BOOL g_com_ok;
extern BOOL g_refreshing; /* list rebuild in progress: ignore selection notifications */

/* ---- ui.c: shell ---- */
void ui_select_page(int page);
void update_nav_badge(void);
/* Theme colors, page layout on WM_SIZE, DPI and Esc for every page. */
INT_PTR CALLBACK child_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp);

/* Page layout: .rc margins converted from dialog units. */
int dlu_x(HWND d, int v);
int dlu_y(HWND d, int v);
void put(HWND d, int id, int x, int y, int w, int h);
void fit_last_column(HWND list);
/* Fills out *w/*h with the page's client size; FALSE while minimized or degenerate. */
BOOL page_size(HWND d, int *w, int *h);

const wchar_t *base_name(const wchar_t *path);
/* List view cell through paths_display. */
void set_cell(HWND list, int row, int col, const wchar_t *text);
/* Appends s to buf (capacity cap), turning lone \n into \r\n. Truncates silently. */
void append_text(wchar_t *buf, size_t cap, const wchar_t *s);
void error_box(HWND owner, const wchar_t *title, DWORD err);

/* ---- ui_alerts.c ---- */
/* Rebuilds the list from the unread alerts; keeps the selection on keep (if still unread). */
void refresh_alerts(const alert_rec *keep);
/* Copies the selected alert. */
BOOL selected_alert(alert_rec *out);
/* Index of the unread alert equal to k, or -1. */
int find_unread(const alert_rec *k);
/* Program / PID / signature / target lines. Returns TRUE when the program is unsigned. */
BOOL append_detail(wchar_t *text, size_t cap, const wchar_t *exe, DWORD pid, const wchar_t *file,
                   BOOL check_sig);
void layout_alerts(HWND d);
INT_PTR CALLBACK alerts_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp);

/* ---- ui_history.c ---- */
/* reload re-reads events.jsonl first. */
void refresh_history(BOOL reload);
BOOL history_visible(void);
void layout_history(HWND d);
INT_PTR CALLBACK history_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp);

/* ---- ui_rules.c ---- */
void refresh_rules(void);
void layout_rules(HWND d);
INT_PTR CALLBACK rules_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp);

/* ---- ui_status.c ---- */
/* Re-reads unread alerts, status texts and lost events; lays out and repaints the page. */
void refresh_status(void);
void layout_status(HWND d);
/* Runs the 60 s refresh timer only while the window is shown on the Status page. */
void status_sync_timer(BOOL window_shown);
INT_PTR CALLBACK status_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp);

/* ---- ui_about.c ---- */
void update_about(void);
void layout_about(HWND d);

#endif
