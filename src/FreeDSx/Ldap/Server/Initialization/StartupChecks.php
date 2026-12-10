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

namespace FreeDSx\Ldap\Server\Initialization;

/**
 * What a server type checks of its configuration, and warns about, as the server starts.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StartupChecks
{
    /**
     * @param list<RequirementInterface> $requirements
     * @param list<AdvisoryInterface> $advisories
     * @param list<AdvisoryInterface> $servedAdvisories Judged against each configuration the server adopts.
     */
    public function __construct(
        private array $requirements = [],
        private array $advisories = [],
        private array $servedAdvisories = [],
    ) {}

    /**
     * @return list<RequirementInterface>
     */
    public function requirements(): array
    {
        return $this->requirements;
    }

    /**
     * @return list<AdvisoryInterface>
     */
    public function advisories(): array
    {
        return $this->advisories;
    }

    /**
     * @return list<AdvisoryInterface>
     */
    public function servedAdvisories(): array
    {
        return $this->servedAdvisories;
    }
}
