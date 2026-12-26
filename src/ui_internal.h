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
/* Program column cell: base name, or "bilinmiyor" for an empty exe. */
void set_program_cell(HWND list, int row, int col, const wchar_t *exe);
/* Header texts of a report list. */
void set_columns(HWND list, const str_id *ids, int n);
/* Appends s to buf (capacity cap), turning lone \n into \r\n. Truncates silently. */
void append_text(wchar_t *buf, size_t cap, const wchar_t *s);
void error_box(HWND owner, const wchar_t *title, DWORD err);
/* Themed modal message (read-only selectable text, "Tamam"). text is shown as given: the
   caller has already put external parts through paths_display. */
void ui_message(HWND owner, const wchar_t *title, const wchar_t *text, BOOL error);
/* Dialog colors and erasing in the theme (CTLCOLOR*, ERASEBKGND): for modal dialogs too. */
BOOL theme_message(HWND dlg, UINT msg, WPARAM wp, INT_PTR *res);

/* ---- ui.c: shared drawing in the theme colors ---- */
/* v DIP in pixels at w's DPI. */
int dpx(HWND w, int v);
/* Brush in the card color (recreated with the theme). */
HBRUSH card_brush(void);
/* Button face: backdrop around the rounded corners; primary = accent fill, secondary = sel
   fill + border; disabled is drawn at 40 % over the backdrop. Font is a TW_FONT_* role. */
void draw_button_face(HDC dc, UINT dpi, const RECT *r, COLORREF backdrop, const wchar_t *text, int font,
                      BOOL primary, BOOL enabled, BOOL pressed);
/* WM_DRAWITEM of a BS_OWNERDRAW push button on a page: face, window text, focus ring. */
void draw_button(const DRAWITEMSTRUCT *di, BOOL primary);
/* Button width that fits its window text. */
int button_width(HWND btn);
#define SEV_COL_DIP 80 /* severity column: the tag fits in both languages */
/* "YÜKSEK" (high_bg / high) or "ORTA" (sel / text2) pill at the left of cell, on backdrop. */
void draw_sev_tag(HDC dc, UINT dpi, const RECT *cell, severity sev, COLORREF backdrop);
/* LVS_OWNERDRAWFIXED report row: cells with an ellipsis; column sev_col as a tag (SEV_NONE:
   its text). */
void draw_list_row(const DRAWITEMSTRUCT *di, int sev_col, severity sev);
/* WM_MEASUREITEM of an owner-drawn report list. */
void measure_list_row(HWND dlg, MEASUREITEMSTRUCT *mi);
/* Header of a report list in the card color with text2 text (the header's NM_CUSTOMDRAW
   goes to the list, not the page, so the list is subclassed). */
void theme_list_header(HWND list);
/* Rounded card r (radius 8 DIP) in the card color with a border; inside a paint block. */
void fill_card(HWND d, const RECT *r);
/* Text in a theme font with GDI (transparent background). */
void draw_text(HDC dc, int font, UINT dpi, COLORREF color, const wchar_t *s, RECT *r, UINT flags);

/* ---- ui_alerts.c ---- */
/* Rebuilds the list from the unread alerts; keeps the selection on keep (if still unread). */
void refresh_alerts(const alert_rec *keep);
/* The alert the detail pane shows. FALSE if none. */
BOOL shown_alert(alert_rec *out);
/* Copies the selected alert. */
BOOL selected_alert(alert_rec *out);
/* Index of the unread alert equal to k, or -1. */
int find_unread(const alert_rec *k);
/* Program / PID / signature / target lines. Returns TRUE when the program is unsigned. */
BOOL append_detail(wchar_t *text, size_t cap, const wchar_t *exe, DWORD pid, const wchar_t *file,
                   BOOL check_sig);
void layout_alerts(HWND d);
/* These set a page's fixed texts, at creation and by ui_relang. The Status and Allow pages have
   none: refresh_status and refresh_rules set all of theirs. */
void alerts_relang(HWND dlg);
INT_PTR CALLBACK alerts_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp);

/* ---- ui_history.c ---- */
/* reload re-reads events.jsonl first. */
void refresh_history(BOOL reload);
BOOL history_visible(void);
void layout_history(HWND d);
void history_relang(HWND dlg);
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
void about_relang(HWND dlg);
INT_PTR CALLBACK about_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp);

#endif
