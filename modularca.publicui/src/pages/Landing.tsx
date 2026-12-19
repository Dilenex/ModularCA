import React from 'react';
import { Link } from 'react-router-dom';
import { usePublicCas } from '../hooks/usePublicCas';
import { caDisplayName, caEntryLink, FALLBACK_HEADING, ownerName, rootsFirst } from './publicCa';

/**
 * The public home page. It is shown to anyone, signed in or not. It leads with whose CA this is,
 * taken from the listed CA certificates (the organization their roots name, else the root's common
 * name), says what the pages are for, and names the CAs published, each a link to its entry on
 * CA Certificates. The two cards are links to the two pages. It names no protocol.
 */
const cards = [
    {
        title: 'CA Certificates',
        description: 'Download the root CA certificate to install and trust, and any intermediate certificates for building chains.',
        path: '/certificates',
    },
    {
        title: 'CRL Downloads',
        description: 'Check whether a certificate has been revoked: download each CA\'s revocation list and find the addresses clients check.',
        path: '/crl',
    },
];

const Landing: React.FC = () => {
    const { cas } = usePublicCas();
    const owner = ownerName(cas);
    const published = rootsFirst(cas);

    return (
        <div className="space-y-10">
            <div className="py-8 sm:py-12 [overflow-wrap:anywhere]">
                {owner && <p className="data-mono uppercase tracking-widest text-accent-ink mb-2">Certificate authority</p>}
                <h1 className="text-2xl sm:text-4xl font-bold text-ink mb-4">{owner ?? FALLBACK_HEADING}</h1>
                <p className="text-base sm:text-lg text-ink-muted max-w-2xl">
                    Get the CA certificate your devices need to trust, and check whether a certificate has been revoked.
                </p>
                {published.length > 0 && (
                    <p className="text-sm text-ink-muted mt-3">
                        Published here:{' '}
                        {published.map((ca, i) => (
                            <React.Fragment key={ca.serialNumber}>
                                {i > 0 && ', '}
                                <Link to={caEntryLink(ca)} className="text-accent-ink underline underline-offset-2 hover:text-accent-hover">
                                    {caDisplayName(ca)}
                                </Link>
                            </React.Fragment>
                        ))}
                    </p>
                )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 sm:gap-6">
                {cards.map((card) => (
                    <Link
                        key={card.path}
                        to={card.path}
                        className="group flex items-start justify-between gap-4 bg-raised border border-line rounded-lg p-5 sm:p-6 shadow-sm hover:border-accent hover:bg-hover hover:shadow-md focus-visible:border-accent transition"
                    >
                        <div className="min-w-0">
                            <h2 className="text-lg font-semibold text-accent-ink group-hover:text-accent-hover transition-colors">
                                {card.title}
                            </h2>
                            <p className="text-sm text-ink-muted mt-1">{card.description}</p>
                        </div>
                        <svg aria-hidden="true" className="w-5 h-5 mt-1 shrink-0 text-accent-ink transition-transform motion-reduce:transition-none group-hover:translate-x-1 group-focus-visible:translate-x-1" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 12h14M13 6l6 6-6 6" />
                        </svg>
                    </Link>
                ))}
            </div>
        </div>
    );
};

export default Landing;
