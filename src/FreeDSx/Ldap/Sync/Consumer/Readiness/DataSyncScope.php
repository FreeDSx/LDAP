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

namespace FreeDSx\Ldap\Sync\Consumer\Readiness;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;

/**
 * The base and filter a replica's data sync runs under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DataSyncScope
{
    public function __construct(
        public Dn $base,
        public string $filter,
    ) {}

    /**
     * The scope a data sync requests, its base spelled by primary names and its filter the one sent when none is set.
     */
    public static function of(
        ConsumerConfig $config,
        AttributeTypeSpelling $spelling,
    ): self {
        $filter = $config->getFilter() ?? Filters::present(AttributeTypeOid::NAME_OBJECT_CLASS);

        return new self(
            $spelling->dn(new Dn((string) $config->getPrimary()->getBaseDn())),
            $filter->toString(),
        );
    }

    public function equals(self $scope): bool
    {
        return $this->base->equals($scope->base) && $this->filter === $scope->filter;
    }
}
