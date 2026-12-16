import React from 'react';
import { Link } from 'react-router-dom';

/**
 * The public home page. It is shown to anyone, signed in or not, so it says only what the
 * product is and links to what a relying party needs: the CA certificates and the CRLs. It
 * names no protocol and reads nothing about the instance.
 */
const cards = [
    {
        title: 'CA Certificates',
        description: 'Download the root CA certificate to install and trust, and any intermediate certificates for building chains.',
        path: '/certificates',
        icon: '⎇',
    },
    {
        title: 'CRL Downloads',
        description: 'Download Certificate Revocation Lists to verify certificate status.',
        path: '/crl',
        icon: '✖',
    },
];

const Landing: React.FC = () => (
    <div className="space-y-12">
        {/* Hero */}
        <div className="text-center py-12">
            <h1 className="text-4xl font-bold text-ink mb-4">ModularCA</h1>
            <p className="text-lg text-ink-muted max-w-2xl mx-auto">
                An open source Certificate Authority providing automated certificate management.
            </p>
        </div>

        {/* Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {cards.map((card) => (
                <Link
                    key={card.path}
                    to={card.path}
                    className="bg-raised border border-line rounded-lg p-6 hover:border-accent transition-colors group"
                >
                    <div className="flex items-start gap-4">
                        <div className="w-10 h-10 bg-sunken rounded-lg flex items-center justify-center text-lg text-accent-ink group-hover:bg-accent-soft transition-colors">
                            {card.icon}
                        </div>
                        <div>
                            <h2 className="text-lg font-semibold text-ink group-hover:text-accent-hover transition-colors">
                                {card.title}
                            </h2>
                            <p className="text-sm text-ink-muted mt-1">{card.description}</p>
                        </div>
                    </div>
                </Link>
            ))}
        </div>
    </div>
);

export default Landing;
