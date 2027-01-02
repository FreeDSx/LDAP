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

    public function __construct(private PhpRuntime $php = new PhpRuntime()) {}

    public function name(string $name): void
    {
        if (!$this->php->supportsProcessTitles()) {
            return;
        }

        @cli_set_process_title(self::PREFIX . $name);
    }

    /**
     * Names the process that owns the server, unless the application gave it a title already.
     */
    public function nameMain(): void
    {
        if (!$this->php->supportsProcessTitles() || (string) cli_get_process_title() !== '') {
            return;
        }

        $this->name(sprintf(
            'main [%s]',
            $this->php->script(),
        ));
    }
}
