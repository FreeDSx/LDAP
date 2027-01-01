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

namespace FreeDSx\Ldap;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Setup\SetupFile;

/**
 * The setup file shared by ServerOptions and ProxyOptions.
 */
trait SetupFileTrait
{
    private ?SetupFile $setupFile = null;

    private bool $isSetUp = false;

    /**
     * @api
     */
    public function getSetupFile(): ?string
    {
        return $this->setupFile?->path;
    }

    /**
     * A PHP file returning a function that sets your own objects, such as a logger, on the options it is given.
     *
     * @throws InvalidArgumentException when the file is missing or not readable
     */
    public function setSetupFile(?string $setupFile): self
    {
        $this->setupFile = $setupFile === null
            ? null
            : new SetupFile($setupFile);
        $this->isSetUp = false;

        return $this;
    }

    /**
     * @internal
     *
     * @throws InvalidArgumentException when the file returns no function
     */
    public function runSetupFile(): void
    {
        if ($this->isSetUp) {
            return;
        }

        $this->setupFile?->run($this);
        $this->isSetUp = true;
    }
}
