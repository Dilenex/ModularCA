import React, { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet, apiPut } from '../api/client';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { DataTable, DataTableColumn, DataTableBulkAction } from '@shared/components/DataTable';
import { FieldHint, labelClass } from '@shared/components/forms';
import { Capabilities } from '@shared/generated';
import { useAuth } from '../context/AuthContext';
import { ChipListInput } from '@shared/components/ChipListInput';
import { invalidItems, listFromValue, listToCsv } from '@shared/components/chipList';
import { validateEmail } from '@shared/validators';
import { SettingsMetaContext } from '../components/SettingsFields';
import { type SettingsIndex, indexSettings } from './settingsMeta';
import { warningDaysFromConfig } from './settingsLists';
import {
    type DeliveryState, type EventDelivery, type NotificationPreference, DAILY_SCAN_EVENTS, NOTIFICATION_EVENTS, channelsText, deliveryBanner, eventNote,
    eventDelivery, eventTitle, resolveRecipients,
} from './notificationEvents';
import { READ_ONLY_DELIVERY_NOTICE, SecurityAlertsTab, deliveryCardNodes } from './NotificationDelivery';
import { CardLayout, type CardLayoutCard } from '@shared/components/CardLayout';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';
import { NOTIFICATION_EVENTS_CARD_ID, notificationAlertCards, notificationDeliveryCards, notificationBlockSets } from './notificationsLayout';

type Tab = 'events' | 'delivery' | 'alerts';

/**
 * The status badge of an event row: green while something carries it, gray otherwise. Why
 * nothing is delivered is the banner's to say, in amber; the rows stay gray.
 */
const DeliveryBadge: React.FC<{ delivery: EventDelivery }> = ({ delivery }) => {
    switch (delivery.status) {
        case 'enabled': return <StatusBadge status="enabled" label="Enabled" />;
        case 'no-delivery': return <StatusBadge status="disabled" label="No delivery" />;
        default: return <StatusBadge status="disabled" label="Disabled" />;
    }
};

/** What decides when an event fires, and where that is set; null for an event with nothing to set. */
const EventParameter: React.FC<{ eventType: string; config: any | null; isAdmin: boolean }> = ({ eventType, config, isAdmin }) => {
    const link = (to: string, text: string) => isAdmin ? <Link to={to} className="underline hover:text-ink">{text}</Link> : <span>{text}</span>;
    const scanOff = !!config?.certExpiryNotification && !config.certExpiryNotification.enabled;
    // Renewals waiting for approval still send CertExpiring with the scan off; said below.
    if (scanOff && eventType !== 'CertExpiring' && DAILY_SCAN_EVENTS.includes(eventType))
        return <FieldHint tone="warn">The daily expiry scan is off, so this is not sent. It is turned on under {link('/settings?tab=Certificates', 'Settings, Certificates, Cert Expiry Notifications')}.</FieldHint>;
    if (eventType === 'PasswordExpiring')
        return <FieldHint>Sent only while the password policy sets a maximum age, under {link('/settings?tab=Security', 'Settings, Security, Password Policy')}.</FieldHint>;
    if (eventType === 'SecurityAlert')
        return <FieldHint>Which alerts are raised, from what severity and how often one repeats, is set on the Security alerts tab.</FieldHint>;
    if (eventType === 'CertExpiring') {
        const days = warningDaysFromConfig(config?.certExpiryNotification);
        if (scanOff)
            return <FieldHint tone="warn">The daily expiry scan is off, so only renewals that wait for approval send this. It is turned on under {link('/settings?tab=Certificates', 'Settings, Certificates, Cert Expiry Notifications')}.</FieldHint>;
        return (
            <FieldHint>
                {days.length ? `Reminders at ${days.join(', ')} days before expiry, inside each certificate's expiry warning; ` : 'Reminders inside each certificate\'s expiry warning; '}
                the warning and alert themselves come from each certificate profile. Set under {link('/settings?tab=Certificates', 'Settings, Certificates, Cert Expiry Notifications')}.
            </FieldHint>
        );
    }
    if (eventType === 'AccountLocked')
        return <FieldHint>The failed sign-in limit is set under {link('/settings?tab=Security', 'Settings, Security, Login Protection')}.</FieldHint>;
    if (eventType === 'CertIssued')
        return <FieldHint>Auto-renewal is set under {link('/settings?tab=Certificates', 'Settings, Certificates, Auto-Renewal')}.</FieldHint>;
    if (eventType === 'TlsCertRenewed')
        return <FieldHint>The certificate is managed on {link('/webtls', 'Web TLS Certificate')}.</FieldHint>;
    return null;
};

const RecipientsCell: React.FC<{ pref: NotificationPreference; state: DeliveryState | null }> = ({ pref, state }) => {
    const r = resolveRecipients(pref, state);
    if (r.kind === 'account') {
        return (
            <span className="text-ink-muted truncate" title={r.copies.length ? `Copies to ${r.copies.join(', ')}` : undefined}>
                The account&apos;s own address{r.copies.length ? `, copies to ${r.copies.join(', ')}` : ''}
            </span>
        );
    }
    if (r.kind === 'none') return <span className="text-ink-muted">No recipients</span>;
    return (
        <span className="inline-flex items-center gap-1.5 min-w-0">
            <span className="truncate">{r.addresses.join(', ')}</span>
            {r.kind === 'admins' && <Tag label="Admin default" />}
        </span>
    );
};

const NotificationManagement: React.FC = () => {
    const { can } = useAuth();
    const isAdmin = can(Capabilities.SystemManage);
    const [searchParams, setSearchParams] = useSearchParams();
    const requested = searchParams.get('tab');
    const tabs: { key: Tab; label: string }[] = [
        { key: 'events', label: 'Events' },
        { key: 'delivery', label: 'Delivery' },
        // The alert settings are part of the configuration only a system administrator may read.
        ...(isAdmin ? [{ key: 'alerts' as const, label: 'Security alerts' }] : []),
    ];
    const tab: Tab = tabs.find((t) => t.key === requested)?.key ?? 'events';
    const selectTab = (t: Tab) => {
        const next = new URLSearchParams(searchParams);
        next.set('tab', t);
        setSearchParams(next, { replace: true });
    };

    const [prefs, setPrefs] = useState<NotificationPreference[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [bulkNote, setBulkNote] = useState<string | null>(null);
    const [delivery, setDelivery] = useState<DeliveryState | null>(null);
    const [config, setConfig] = useState<any | null>(null);
    const [settingsMeta, setSettingsMeta] = useState<SettingsIndex>(new Map());

    const [editTarget, setEditTarget] = useState<NotificationPreference | null>(null);
    const [editForm, setEditForm] = useState<{ recipients: string[]; enabled: boolean }>({ recipients: [], enabled: true });
    const [editError, setEditError] = useState<NoticeInput | null>(null);
    const [saving, setSaving] = useState(false);

    const loadPrefs = async () => {
        setLoading(true);
        setError(null);
        try {
            const data = await apiGet<any>('/api/v1/admin/notifications');
            setPrefs(Array.isArray(data) ? data : (data?.items || []));
        } catch (err: any) {
            setError(errorNotice(err, 'Failed to load notification preferences'));
        }
        setLoading(false);
    };

    /* Everyone who may open the page reads the delivery summary; a system administrator also reads
       the configuration the Delivery and Security alerts tabs edit, and what the settings store says
       of each field. */
    const loadDelivery = async () => {
        try {
            if (isAdmin) {
                const c = await apiGet<any>('/api/v1/admin/config');
                setConfig(c);
                setDelivery({ email: c.email, webhook: c.webhook });
            } else {
                setDelivery(await apiGet<DeliveryState>('/api/v1/admin/notifications/delivery'));
            }
        } catch {
            setDelivery(null);
        }
        if (isAdmin) {
            apiGet<any>('/api/v1/admin/settings', { toast: false })
                .then((d) => setSettingsMeta(indexSettings(d?.settings)))
                .catch(() => setSettingsMeta(new Map()));
        }
    };

    useEffect(() => { loadPrefs(); loadDelivery(); }, [isAdmin]);

    const bulkSetEnabled = async (rows: NotificationPreference[], enabled: boolean) => {
        const targets = rows.filter((p) => p.enabled !== enabled);
        if (targets.length === 0) { setBulkNote(`Email is already ${enabled ? 'on' : 'off'} for the selected events.`); setTimeout(() => setBulkNote(null), 3000); return; }
        let failed = 0;
        for (const p of targets) {
            try { await apiPut(`/api/v1/admin/notifications/${p.eventType}`, { enabled }); } catch { failed++; }
        }
        if (failed > 0) { setBulkNote(`${failed} of ${targets.length} could not be changed; the table shows the current state.`); setTimeout(() => setBulkNote(null), 6000); }
        loadPrefs();
    };

    const openEdit = (p: NotificationPreference) => {
        setEditForm({ recipients: listFromValue(p.recipients), enabled: !!p.enabled });
        setEditError(null);
        setEditTarget(p);
    };

    const recipientsInvalid = invalidItems(editForm.recipients, validateEmail).length > 0;

    const saveEdit = async () => {
        if (!editTarget || recipientsInvalid) return;
        setSaving(true);
        try {
            await apiPut(`/api/v1/admin/notifications/${editTarget.eventType}`, { enabled: editForm.enabled, recipients: listToCsv(editForm.recipients) });
            setEditTarget(null);
            loadPrefs();
        } catch (err: any) {
            setEditError(errorNotice(err, 'Failed to save'));
        } finally {
            setSaving(false);
        }
    };

    const columns: DataTableColumn<NotificationPreference>[] = useMemo(() => [
        { key: 'status', header: 'Status', defaultWidth: 110, truncate: false,
            exportValue: (p) => eventDelivery(p, delivery).status,
            render: (p) => <DeliveryBadge delivery={eventDelivery(p, delivery)} /> },
        { key: 'eventType', header: 'Event', defaultWidth: 300, minWidth: 200, truncate: false, exportValue: (p) => p.eventType,
            render: (p) => (
                <div className="min-w-0">
                    <div className="truncate"><span className="text-ink font-medium">{eventTitle(p.eventType)}</span> <span className="data-mono text-[11px] text-ink-muted">{p.eventType}</span></div>
                    {eventNote(p) && <div className="text-xs text-ink-muted truncate">{eventNote(p)}</div>}
                </div>
            ) },
        { key: 'channels', header: 'Channels', defaultWidth: 200, exportValue: (p) => channelsText(eventDelivery(p, delivery).channels),
            render: (p) => {
                const d = eventDelivery(p, delivery);
                return (
                    <span className={d.status === 'enabled' ? 'text-ink' : 'text-ink-muted'}>
                        {channelsText(d.channels)}
                        {!p.enabled && <span className="text-ink-muted"> (email off)</span>}
                    </span>
                );
            } },
        { key: 'recipients', header: 'Recipients', defaultWidth: 260,
            exportValue: (p) => { const r = resolveRecipients(p, delivery); return r.kind === 'override' || r.kind === 'admins' ? r.addresses.join(', ') : r.kind === 'account' ? ['account', ...r.copies].join(', ') : r.kind; },
            render: (p) => <RecipientsCell pref={p} state={delivery} /> },
    ], [delivery]);

    const bulkActions: DataTableBulkAction<NotificationPreference>[] = [
        { label: 'Edit', single: true, onClick: (rows) => openEdit(rows[0]) },
        { label: 'Email on', onClick: (rows) => bulkSetEnabled(rows, true) },
        { label: 'Email off', onClick: (rows) => bulkSetEnabled(rows, false) },
    ];

    const renderDrawer = (p: NotificationPreference) => {
        const info = NOTIFICATION_EVENTS[p.eventType];
        const d = eventDelivery(p, delivery);
        return (
            <div className="text-sm space-y-1">
                <DetailField label="Event" value={<>{eventTitle(p.eventType)} <span className="data-mono text-xs text-ink-muted">{p.eventType}</span></>} />
                <DetailField label="Status" value={<DeliveryBadge delivery={d} />} />
                <DetailField label="Raised by" value={info ? info.raisedBy : 'Not known to this console.'} />
                <DetailField label="Email for this event" value={p.enabled ? 'On' : 'Off'} />
                <DetailField label="Channels" value={channelsText(d.channels)} />
                <DetailField label="Recipients" value={<RecipientsCell pref={p} state={delivery} />} />
                <EventParameter eventType={p.eventType} config={config} isAdmin={isAdmin} />
                <p className="text-[11px] text-ink-muted pt-2">The email switch governs email only. Webhooks receive the event while they are on and an endpoint takes it.</p>
            </div>
        );
    };

    const banner = delivery ? deliveryBanner(delivery) : null;

    // Each tab is its own set of cards (notificationsLayout.ts): the Events table as a list page's
    // one table (TablePage), the Delivery and Security alerts forms as medium cards. The heading,
    // the banner and the tabs move with the cards.
    const heading = (<>
        <h1 className="text-xl font-semibold text-ink">Notifications</h1>

        {banner && <InlineNotice notice={banner.text} severity={banner.tone} />}

        <div className="tab-strip">
            {tabs.map((t) => (
                <button key={t.key} type="button" onClick={() => selectTab(t.key)}
                    className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 whitespace-nowrap ${tab === t.key
                        ? 'text-accent-ink border-accent'
                        : 'text-ink-muted border-transparent hover:text-ink'}`}>
                    {t.label}
                </button>
            ))}
        </div>
    </>);

    const loadingLine = <div className="p-4 text-sm text-ink-muted">Loading...</div>;
    let header: React.ReactNode = heading;
    let cards: CardLayoutCard[] = [];
    if (tab === 'events') {
        header = (<>
            {heading}
            <div className="space-y-2">
                <p className="text-xs text-ink-muted max-w-4xl">
                    Which events are delivered, by which channel, and to whom. Each event&apos;s switch turns its email on or off; webhooks
                    receive an event while they are on and an endpoint takes it. Select rows to edit them.
                </p>
                {bulkNote && <InlineNotice notice={bulkNote} severity="info" variant="line" />}
            </div>
        </>);
    } else if (tab === 'delivery') {
        const nodes = deliveryCardNodes({ config, delivery, settingsMeta, onSaved: loadDelivery });
        header = (<>
            {heading}
            {!isAdmin && <InlineNotice severity="info" notice={READ_ONLY_DELIVERY_NOTICE} />}
            {isAdmin && !config && loadingLine}
        </>);
        cards = notificationDeliveryCards({ admin: isAdmin, loaded: !!config }).map((c) => ({ ...c, content: nodes[c.id] }));
    } else if (tab === 'alerts' && isAdmin) {
        header = (<>
            {heading}
            {!config && loadingLine}
        </>);
        cards = notificationAlertCards({ loaded: !!config }).map((c) => ({ ...c, content: <SecurityAlertsTab config={config} onSaved={loadDelivery} /> }));
    }

    // One block for the three tabs, so the heading, the banner and the tabs keep their place.
    const blockSets = notificationBlockSets({ tableAsk: tableAskWidth(columns, { open: true, tick: true }), admin: isAdmin });
    const eventsTable = (
        <TablePage id={NOTIFICATION_EVENTS_CARD_ID} ask={tableAskWidth(columns, { open: true, tick: true })} header={header} blockSets={blockSets}>
            <DataTable<NotificationPreference>
                width="full"
                tableId="notification-prefs"
                title="Events"
                rows={prefs}
                rowKey={(p) => p.eventType}
                loading={loading}
                error={error}
                empty="No notification preferences found"
                columns={columns}
                selectable
                bulkActions={bulkActions}
                exportFileName="notification-preferences"
                renderDrawer={renderDrawer}
                drawerTitle={(p) => eventTitle(p.eventType)}
            />
        </TablePage>
    );

    return (
        <SettingsMetaContext.Provider value={settingsMeta}>
            <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
                {tab === 'events' ? eventsTable : <CardLayout header={header} cards={cards} mediumOrder="listed" blockSets={blockSets} />}

                {editTarget && (
                    <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim p-4" onClick={() => setEditTarget(null)}>
                        <div className="dialog-panel bg-raised border border-line rounded-xl shadow-2xl w-full max-w-lg" onClick={(e) => e.stopPropagation()}>
                            <div className="px-6 py-4 border-b border-line flex items-center justify-between">
                                <h3 className="text-lg font-bold text-ink">Edit Notification</h3>
                                <button onClick={() => setEditTarget(null)} className="text-ink-muted hover:text-ink text-xl leading-none" aria-label="Close">×</button>
                            </div>
                            <div className="p-6 space-y-4">
                                <div className="text-sm text-ink"><span className="font-medium">{eventTitle(editTarget.eventType)}</span> <span className="data-mono text-xs text-ink-muted">{editTarget.eventType}</span></div>
                                <label className="flex items-center gap-2 text-sm text-ink">
                                    <input type="checkbox" checked={editForm.enabled} onChange={(e) => setEditForm({ ...editForm, enabled: e.target.checked })} className="h-4 w-4 rounded border-line-strong text-accent-ink focus:ring-accent" />
                                    Send by email
                                </label>
                                <FieldHint>Webhooks receive this event whatever this switch says, while they are on and an endpoint takes it.</FieldHint>
                                <EventParameter eventType={editTarget.eventType} config={config} isAdmin={isAdmin} />
                                {NOTIFICATION_EVENTS[editTarget.eventType]?.recipient === 'account' ? (
                                    <div>
                                        <label htmlFor="notif-override-recipients" className={labelClass}>Copies To</label>
                                        <ChipListInput id="notif-override-recipients" value={editForm.recipients} onChange={(next) => { setEditForm({ ...editForm, recipients: next }); setEditError(null); }}
                                            validate={validateEmail} caseInsensitive placeholder="Leave empty to send no copies" />
                                        <FieldHint>This email goes to the address of the account concerned. Addresses here get a copy; the admin recipients do not.</FieldHint>
                                        {recipientsInvalid && <p className="mt-1 text-xs text-warn">Fix the addresses marked invalid before saving.</p>}
                                    </div>
                                ) : (
                                    <div>
                                        <label htmlFor="notif-override-recipients" className={labelClass}>Override Recipients</label>
                                        <ChipListInput id="notif-override-recipients" value={editForm.recipients} onChange={(next) => { setEditForm({ ...editForm, recipients: next }); setEditError(null); }}
                                            validate={validateEmail} caseInsensitive placeholder="Leave empty to use the admin recipients" />
                                        {recipientsInvalid && <p className="mt-1 text-xs text-warn">Fix the addresses marked invalid before saving.</p>}
                                    </div>
                                )}
                                {editError && <InlineNotice notice={editError} variant="line" />}
                            </div>
                            <div className="px-6 py-4 border-t border-line flex justify-end gap-3">
                                <button onClick={() => setEditTarget(null)} disabled={saving} className="px-4 py-2 text-sm bg-sunken text-ink rounded hover:bg-hover">Cancel</button>
                                <button onClick={saveEdit} disabled={saving || recipientsInvalid} className="px-4 py-2 text-sm font-semibold bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50">{saving ? 'Saving...' : 'Save'}</button>
                            </div>
                        </div>
                    </div>
                )}
            </div>
        </SettingsMetaContext.Provider>
    );
};

export default NotificationManagement;
