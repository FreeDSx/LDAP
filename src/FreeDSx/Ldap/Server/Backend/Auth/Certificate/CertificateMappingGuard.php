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
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Config\Stored\CertificateMapping;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AuthSection;

/**
 * Whether the schema lets an entry be found by the attribute certificates are mapped to.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CertificateMappingGuard
{
    public function __construct(private Schema $schema) {}

    public function isUsable(CertificateMapping $mapping): bool
    {
        $attribute = $mapping->getAttribute();

        return $this->schema->getEqualityRuleOid($attribute) !== null
            && !$this->schema->isConfidential($attribute);
    }

    /**
     * Checked on a write only: a replica whose schema lacks the attribute keeps serving everyone else.
     *
     * @throws OperationException when the entry holds a mapping that could never log a certificate in
     */
    public function assertUsable(Entry $updated): void
    {
        if (!$updated->getDn()->equals(ConfigDn::Auth->dn())) {
            return;
        }
        $mapping = AuthSection::certificateMappingOf($updated);

        if ($mapping === null || $this->isUsable($mapping)) {
            return;
        }

        throw new OperationException(
            'A certificate can only be mapped to an attribute that is in the schema, has an equality rule and is not confidential.',
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }
}
