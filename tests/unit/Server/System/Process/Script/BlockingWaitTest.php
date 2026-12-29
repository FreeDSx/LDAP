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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\Script;

use FreeDSx\Ldap\Server\System\Process\Script\BlockingWait;
use PHPUnit\Framework\TestCase;

use function fclose;
use function feof;
use function fread;
use function fwrite;
use function is_resource;
use function stream_socket_pair;

use const PHP_OS_FAMILY;
use const STREAM_IPPROTO_IP;
use const STREAM_PF_INET;
use const STREAM_PF_UNIX;
use const STREAM_SOCK_STREAM;

final class BlockingWaitTest extends TestCase
{
    /**
     * @var resource
     */
    private $connection;

    /**
     * @var resource
     */
    private $script;

    private BlockingWait $subject;

    protected function setUp(): void
    {
        $pair = stream_socket_pair(
            PHP_OS_FAMILY === 'Windows' ? STREAM_PF_INET : STREAM_PF_UNIX,
            STREAM_SOCK_STREAM,
            STREAM_IPPROTO_IP,
        );
        self::assertIsArray($pair);
        [$this->connection, $this->script] = $pair;
        $this->subject = new BlockingWait(
            $this->connection,
            500,
        );
    }

    public function test_it_leaves_what_it_waited_for_to_be_read(): void
    {
        fwrite(
            $this->script,
            'answer',
        );

        $this->subject->forOutput();

        self::assertSame(
            'answer',
            fread(
                $this->connection,
                100,
            ),
        );
    }

    public function test_it_gives_up_on_a_script_that_sends_nothing(): void
    {
        $this->subject->forOutput();

        self::assertFalse(feof($this->connection));
    }

    public function test_there_is_nothing_to_wait_for_on_a_closed_connection(): void
    {
        fclose($this->connection);

        $this->subject->forOutput();

        self::assertFalse(is_resource($this->connection));
    }
}
