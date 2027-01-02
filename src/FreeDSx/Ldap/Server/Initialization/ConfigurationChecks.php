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
 * What the server checks of its configuration and warns about, at startup and on each reload.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigurationChecks
{
    /**
     * @param list<RequirementInterface> $requirements Checked at startup and on each reload.
     * @param list<AdvisoryInterface> $startupAdvisories Judged once, as the server starts.
     * @param list<AdvisoryInterface> $servedAdvisories Judged against each configuration the server adopts.
     * @param list<RequirementInterface> $startupRequirements Checked once, as the server starts.
     */
    public function __construct(
        private array $requirements = [],
        private array $startupAdvisories = [],
        private array $servedAdvisories = [],
        private array $startupRequirements = [],
    ) {}

    /**
     * @return list<RequirementInterface>
     */
    public function requirements(): array
    {
        return $this->requirements;
    }

    /**
     * @return list<RequirementInterface>
     */
    public function startupRequirements(): array
    {
        return $this->startupRequirements;
    }

    /**
     * @return list<AdvisoryInterface>
     */
    public function startupAdvisories(): array
    {
        return $this->startupAdvisories;
    }

    /**
     * @return list<AdvisoryInterface>
     */
    public function servedAdvisories(): array
    {
        return $this->servedAdvisories;
    }

    /**
     * These checks followed by the other's, keeping each requirement here ahead of every one of the other's.
     */
    public function merge(self $other): self
    {
        return new self(
            [...$this->requirements, ...$other->requirements],
            [...$this->startupAdvisories, ...$other->startupAdvisories],
            [...$this->servedAdvisories, ...$other->servedAdvisories],
            [...$this->startupRequirements, ...$other->startupRequirements],
        );
    }
}
