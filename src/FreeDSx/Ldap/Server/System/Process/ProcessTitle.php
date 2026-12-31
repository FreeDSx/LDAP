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

namespace FreeDSx\Ldap\Server\System\Process;

use FreeDSx\Ldap\Server\System\Php\PhpRuntime;

use function cli_get_process_title;
use function cli_set_process_title;
use function sprintf;

/**
 * Names the processes of a server for the tools that list them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ProcessTitle
{
    private const PREFIX = 'freedsx: ';

    /**
     * @param bool $namesMain False when the main process forks others that would keep its name.
     */
    public function __construct(
        private PhpRuntime $php = new PhpRuntime(),
        private bool $namesMain = true,
    ) {}

    public function name(string $name): void
    {
        if (!$this->isSupported()) {
            return;
        }

        @cli_set_process_title(self::PREFIX . $name);
    }

    /**
     * Names the process that owns the server, unless the application gave it a title already.
     */
    public function nameMain(): void
    {
        if (!$this->namesMain || !$this->isSupported()) {
            return;
        }
        if ((string) cli_get_process_title() !== '') {
            return;
        }

        $this->name(sprintf(
            'main [%s]',
            $this->php->script(),
        ));
    }

    /**
     * On Windows a title only renames the console window that every process of the server shares.
     */
    private function isSupported(): bool
    {
        return !$this->php->isWindows()
            && $this->php->hasFunction('cli_set_process_title')
            && $this->php->hasFunction('cli_get_process_title');
    }
}
