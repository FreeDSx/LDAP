<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Server\Backend\Auth\Certificate;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\MatchingEntrySearch;
use FreeDSx\Ldap\Server\Config\Stored\CertificateMapping;
use FreeDSx\Ldap\Server\Logging\CertificateRefusedReason;
use FreeDSx\Socket\Tls\Certificate;

use function array_map;
use function count;

/**
 * Maps a certificate to the one entry holding a name of it in the attribute the stored mapping gives.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AttributeCredentialMapper implements ExternalCredentialMapperInterface
{
    public function __construct(
        private CertificateMapping $mapping,
        private CertificateMappingGuard $guard,
        private MatchingEntrySearch $entries,
        private AttributeTypeSpelling $spelling,
        private CertificateRefusals $refusals,
    ) {}

    /**
     * @throws OperationException when the entries cannot be searched
     */
    public function map(Certificate $certificate): ?AuthzId
    {
        if (!$this->guard->isUsable($this->mapping)) {
            return $this->refuse(
                $certificate,
                CertificateRefusedReason::UnusableAttribute,
            );
        }
        $matches = $this->entriesNamedBy($certificate);

        return match (count($matches)) {
            0 => $this->refuse(
                $certificate,
                CertificateRefusedReason::NoMatch,
            ),
            1 => AuthzId::fromDn($matches[0]->getDn()),
            default => $this->refuse(
                $certificate,
                CertificateRefusedReason::SeveralMatches,
            ),
        };
    }

    /**
     * @return list<Entry>
     *
     * @throws OperationException
     */
    private function entriesNamedBy(Certificate $certificate): array
    {
        $names = CertificateNames::of($certificate)->getValues($this->mapping->getName());

        if ($names === []) {
            return [];
        }
        $isNamed = Filters::or(...array_map(
            fn(string $name): EqualityFilter => Filters::equal(
                $this->mapping->getAttribute(),
                $name,
            ),
            $names,
        ));

        // Storage only knows an attribute by its primary name.
        $this->spelling->rewriteFilter($isNamed);
        $matches = $this->entries->matching($isNamed);

        if (count($matches) < 2) {
            return $matches;
        }

        // Anyone able to copy a name into another entry could otherwise block the certificate's login.
        $enrolled = $this->entries->matching(Filters::and(
            $isNamed,
            Filters::equal(
                AttributeTypeOid::NAME_FREEDSX_CERTIFICATE_FINGERPRINT,
                $certificate->getFingerprint(),
            ),
        ));

        return $enrolled === []
            ? $matches
            : $enrolled;
    }

    private function refuse(
        Certificate $certificate,
        CertificateRefusedReason $reason,
    ): null {
        $this->refusals->record(
            $certificate,
            $reason,
        );

        return null;
    }
}
